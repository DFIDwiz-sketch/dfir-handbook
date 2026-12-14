---
title: "Home SOC Lab Setup Guide (Standard VMware Build)"
tags:
  - training
  - blue-team
  - soc
  - lab
  - splunk
  - zeek
  - sysmon
---

# Home SOC Lab Setup Guide (Standard VMware Build) { #home-soc-lab-setup }

This is the build manual for an **isolated home SOC lab** where you can practise Modules 1–5 of [SOC Defence Against AI-Accelerated Attacks](index.md) using only free tools. Three VMs — an attack box (Kali), a SOC server (Ubuntu: Splunk + Zeek) and a victim (Windows 11) — sit on a single isolated VMware network.

| Item | Details |
|---|---|
| Audience | Learners and instructors who want to take the labs all the way to **searching in a real SIEM** |
| Time | About 3–4 hours for a first build (not counting downloads) |
| Host PC | 16–32 GB RAM and 150 GB free disk to run all three at once (less than that? see the [appendix](#low-spec)) |
| Cost | Nothing (VMware Workstation Pro, Splunk trial/free licence, Windows 11 evaluation, Kali, Ubuntu and Zeek are all free) |

!!! tip "You can do most of the course labs without this lab"
    Labs 2, 4 and 5, and the Python part of Lab 3, run on any PC with **just Python 3**, and Lab 1 only needs Docker and tshark. The Windows VM is only needed for Lab 3-B. This lab builds on top of that: it lets you **run the course's SPL queries in a real Splunk** and practise detection on genuine logs from Zeek and Sysmon.

!!! info "What we corrected from the original guide"
    Checking the original guide turned up the following. The reasons are explained at each step.

    1. **Sysmon events 7 and 10 weren't actually being recorded.** The SwiftOnSecurity config leaves the rules for both events empty, so nothing is logged. We've added a step that puts two rules into the config ([4.1](#sysmon-logging)).
    2. **The Splunk index names didn't match the course queries.** The course uses `windows` and `azure`, but the original created `sysmon`, `wineventlog` and `identity`. They now match, so the course queries work as written ([3.5](#splunk-setup), [chapter 7](#query-mapping)).
    3. **There was no way to set the Zeek log sourcetypes.** The course queries use `zeek:conn` and `zeek:ssl`, so we've added config files that give each log file its own sourcetype.
    4. We couldn't confirm a `zeek-8.0-devel` package in the Ubuntu Zeek repository, so it's been replaced with the tools Zeek's own documentation lists for building plugins (`g++`, `cmake`, `make`, `libpcap-dev`).
    5. The Module 5 Ollama code told you to replace a function **that doesn't exist in the actual Lab 5 script** (`simulated_llm_inference`). We've rewritten it to replace the script's current `stub_llm` and checked that it works ([chapter 8](#ollama)).
    6. We've updated things that have changed: the Sysmon add-on's current sourcetype (`XmlWinEventLog`), Windows 10 evaluations no longer being offered, and VMware Workstation Pro now being free for everyone, commercial use included.

## 1. Lab architecture and network design { #architecture }

To keep the simulated attack traffic from leaking onto the internet or a work network, all three VMs share VMware's **host-only range `192.168.56.0/24`**.

![Under the host PC is the VMnet1 host-only virtual switch, with three VMs connected below it: the Kali Attack Box (192.168.56.30), the Ubuntu SOC-SIEM and sensor (192.168.56.10) and the Windows 11 Victim (192.168.56.20). Simulated traffic from Kali is logged by Zeek, and Windows event logs are sent by the Universal Forwarder to port 9997 on Ubuntu. Each VM's NAT adapter is connected only during installation.](figures/home-soc-lab-network.svg)

| Node | OS | Lab IP | Recommended spec (vCPU / RAM / disk) | Role and modules |
|---|---|---|---|---|
| **SOC-SIEM-Sensor** | Ubuntu 24.04 Server | `192.168.56.10` | 4 / 6–8 GB / 60 GB | Splunk SIEM, Zeek + JA4 sensor, lab target web app (all of M1–M5) |
| **Victim-Win11** | Windows 11 Enterprise evaluation | `192.168.56.20` | 2 / 4 GB / 64 GB | Generates Sysmon and PowerShell logs (M3, M4) |
| **Attack-Kali** | Kali Linux (VMware image) | `192.168.56.30` | 2 / 2–4 GB / 40 GB | Simulated recon and scanning, Python hunting and AI triage labs (M1, M2, M4, M5) |

!!! note "Give Windows 11 at least 64 GB of disk"
    The original said 50 GB, but Windows 11's minimum storage requirement is 64 GB, so setup can fail. We've changed it to 64 GB.

## 2. Step 1 — Isolate the VMware virtual network { #step-1-network }

1. Install **VMware Workstation Pro**. Since November 2024 it's free for personal, commercial and educational use alike (download from the Broadcom support portal; an account is required).
2. Open `Edit → Virtual Network Editor` and click **Change Settings** at the bottom right (needs admin rights).
3. Select **VMnet1 (Host-only)** and set it up as follows:
    - Select **Host-only (connect VMs internally in a private network)**
    - Tick **Connect a host virtual adapter to this network** — so you can open `http://192.168.56.10:8000` in a browser on the host PC
    - Untick **Use local DHCP service to distribute IP address to VMs** — so it doesn't clash with the static IPs
    - **Subnet IP** `192.168.56.0`, **Subnet mask** `255.255.255.0`
4. **The two-adapter rule:** give each VM **NIC 1 (`NAT`)** for installation and **NIC 2 (`Custom: VMnet1`)** for the labs. Once installation and checks are done, right before the snapshot, **untick Connected on NIC 1** to isolate the lab completely.

!!! warning "Two common snags"
    - **PCs that also have VirtualBox:** VirtualBox's default host-only range is also `192.168.56.0/24`, so the addresses clash. Remove the VirtualBox adapter, or move this whole lab to another range (e.g. `192.168.57.0/24`).
    - **Zeek can't see traffic between the other VMs:** Zeek always sees traffic to and from Ubuntu itself. To see traffic **between other VMs**, such as Kali ↔ Windows, the virtual switch has to pass those packets to Ubuntu as well (promiscuous mode). On a Windows host this usually just works; on a Linux host you need to give write access to `/dev/vmnet*`. Most course labs target Ubuntu directly, so you can get by without it.

## 3. Step 2 — SOC-SIEM and network sensor (Ubuntu 24.04) { #step-2-soc }

Build it in this order: time zone → static IP → Docker → Zeek → Splunk. **Install Zeek before Splunk** (see the warning in 3.4).

### 3.1. Time zone (UTC) and static IP { #ubuntu-ip }

```bash
sudo timedatectl set-timezone UTC
ip a    # find the second interface, the one on VMnet1 (e.g. ens34)
```

Create `/etc/netplan/99-lab-static.yaml` (use the interface name from `ip a`).

```yaml
network:
  version: 2
  ethernets:
    ens34:
      dhcp4: false
      addresses:
        - 192.168.56.10/24
```

```bash
sudo chmod 600 /etc/netplan/99-lab-static.yaml
sudo netplan apply
ip a show ens34    # check for 192.168.56.10/24
```

### 3.2. Docker and Docker Compose { #docker }

```bash
sudo apt update
sudo apt install -y ca-certificates curl gnupg
sudo install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/ubuntu/gpg | sudo gpg --dearmor -o /etc/apt/keyrings/docker.gpg
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo "$VERSION_CODENAME") stable" | sudo tee /etc/apt/sources.list.d/docker.list > /dev/null
sudo apt update
sudo apt install -y docker-ce docker-ce-cli containerd.io docker-compose-plugin
sudo usermod -aG docker $USER
```

**Log out and back in** for the group change to take effect. (The original's `newgrp docker` opens a new shell, so if you paste the commands all at once, the lines after it may not run.) After logging back in, check with `docker run --rm hello-world`.

### 3.3. Zeek 8.0 LTS + JSON logs + JA4 { #zeek }

Zeek 8.0 is the current LTS (long-term support) release. Follow the Ubuntu 24.04 steps from Zeek's own documentation.

```bash
echo 'deb https://download.opensuse.org/repositories/security:/zeek/xUbuntu_24.04/ /' | sudo tee /etc/apt/sources.list.d/security:zeek.list
curl -fsSL https://download.opensuse.org/repositories/security:zeek/xUbuntu_24.04/Release.key | gpg --dearmor | sudo tee /etc/apt/trusted.gpg.d/security_zeek.gpg > /dev/null
sudo apt update
sudo apt install -y zeek-8.0 g++ cmake make libpcap-dev git

echo 'export PATH=$PATH:/opt/zeek/bin' >> ~/.bashrc
source ~/.bashrc
zeek --version
```

The `zeek-8.0` package installs Zeek, the `zkg` package manager and Spicy together under `/opt/zeek`. `g++`, `cmake`, `make` and `libpcap-dev` are the tools needed to **build plugins** such as JA4.

**① Install the JA4 package (for Module 1)**

```bash
sudo /opt/zeek/bin/zkg autoconfig
sudo /opt/zeek/bin/zkg install --force zeek/foxio/ja4
```

!!! note "Two JA4 packages, and the licence"
    - `zeek/foxio/ja4` is FoxIO's official package. It has recently become a compiled plugin, so it needs the build tools above. If the build fails, you can install the scripts-only `zeek/foxio/ja4-zeek-scripts` instead (a little slower).
    - **JA4 (the TLS client fingerprint) is BSD-licensed**, but the rest of JA4+ (JA4S, JA4H and so on) is under the **FoxIO License 1.1**. You can use it for learning, research and protecting your own organisation, but selling a product that includes JA4+ needs a separate licence.

**② Edit the config files**

- `/opt/zeek/etc/node.cfg`: set `interface=` in the `[zeek]` section to the VMnet1 interface (`interface=ens34`)
- `/opt/zeek/etc/networks.cfg`: add the line `192.168.56.0/24    Local Lab Network`
- Add to the bottom of `/opt/zeek/share/zeek/site/local.zeek`:

```zeek
@load policy/tuning/json-logs.zeek
@load packages
```

**③ Deploy and check status**

```bash
sudo /opt/zeek/bin/zeekctl deploy
sudo /opt/zeek/bin/zeekctl status    # success if Status is running
ls -l /opt/zeek/logs/current/        # check that conn.log and friends appear
```

!!! warning "Zeek doesn't start by itself after a reboot"
    Zeek started with `zeekctl` won't come back on its own after the VM restarts. Either run `sudo /opt/zeek/bin/zeekctl start` each time you boot the VM, or add `*/5 * * * * /opt/zeek/bin/zeekctl cron` to root's crontab, which restarts Zeek if it has stopped.

### 3.4. Splunk Enterprise + lab target web app (Docker Compose) { #splunk-docker }

```bash
mkdir -p ~/soc-stack && cd ~/soc-stack
cat << 'EOF' > docker-compose.yml
services:
  splunk:
    image: splunk/splunk:latest
    container_name: soc-splunk
    hostname: soc-splunk
    restart: unless-stopped
    environment:
      - SPLUNK_START_ARGS=--accept-license
      - SPLUNK_GENERAL_TERMS=--accept-sgt-current-at-splunk-com
      - SPLUNK_PASSWORD=LabPassword123!
      # uncomment after the 60-day trial to switch to the free licence (500 MB/day)
      # - SPLUNK_LICENSE_URI=Free
    ports:
      - "8000:8000"   # Splunk web
      - "8088:8088"   # HTTP Event Collector (HEC)
      - "8089:8089"   # management port
      - "9997:9997"   # Universal Forwarder receiving
    volumes:
      - splunk_etc:/opt/splunk/etc
      - splunk_var:/opt/splunk/var
      - /opt/zeek/logs/current:/zeek-logs:ro

  target-webapp:
    image: kennethreitz/httpbin:latest
    container_name: m1-target-webapp
    restart: unless-stopped
    ports:
      - "8080:80"     # Module 1 automated recon target

volumes:
  splunk_etc:
  splunk_var:
EOF

docker compose up -d
docker logs -f soc-splunk    # wait 2–3 minutes for "Ansible playbook complete", then Ctrl+C
```

| Setting | Explanation |
|---|---|
| `SPLUNK_GENERAL_TERMS` | Acceptance of the Splunk General Terms, **required** from Splunk Enterprise 10.x. Without it the container won't start |
| `SPLUNK_PASSWORD` | Lab password. Never use it outside the isolated lab |
| `/opt/zeek/logs/current:/zeek-logs:ro` | Mounts Zeek's current log folder into the Splunk container, read-only |
| `httpbin` | A test web server that echoes requests back. The target for the Module 1 recon lab |

!!! warning "Install Zeek first"
    `/opt/zeek/logs/current` is a link that Zeek creates. If you start Splunk before Zeek exists, Docker creates an **empty folder** in its place, and Zeek's logs never show up in Splunk. If that's already happened, fix it in this order: `docker compose down` → delete the empty folder → `zeekctl deploy` → `docker compose up -d`.

!!! note "Switching to the free licence removes the login"
    When the 60-day trial ends and you switch to `SPLUNK_LICENSE_URI=Free`, you can keep going free at up to 500 MB a day, but **login (authentication) and alerting go away**. That's fine in an isolated lab, but don't use the same setup anywhere exposed.

### 3.5. Initial Splunk setup { #splunk-setup }

In a browser on the host PC, log in to `http://192.168.56.10:8000` as `admin` / `LabPassword123!`.

**① Create indexes** (`Settings → Indexes → New Index`)

Create these four to match the index names in the course queries.

| Index | What goes in it | Course queries that use it |
|---|---|---|
| `zeek` | Zeek conn, ssl, http and dns logs | Modules 1, 4 |
| `windows` | Sysmon, PowerShell and Windows Security logs | Modules 3, 4 |
| `azure` | Entra ID sign-in logs (sample JSON upload) | Module 2 |
| `siem_alerts` | Sample alerts (JSON upload) | Module 5 |

**② Open the receiving port** (`Settings → Forwarding and receiving → Configure receiving`): add **`9997`**

**③ Collect Zeek logs — one sourcetype per log type**

The course queries use per-log names such as `sourcetype="zeek:conn"` and `"zeek:ssl"`. A single folder input in the web UI can't give each file its own sourcetype, so drop in two config files directly.

```bash
docker exec -u splunk soc-splunk bash -c 'mkdir -p /opt/splunk/etc/apps/lab_zeek/local && cd /opt/splunk/etc/apps/lab_zeek/local &&
for t in conn ssl http dns; do
  printf "[monitor:///zeek-logs/%s.log]\nindex = zeek\nsourcetype = zeek:%s\ndisabled = false\n\n" $t $t >> inputs.conf
  printf "[zeek:%s]\nKV_MODE = json\nSHOULD_LINEMERGE = false\nTIME_PREFIX = \"ts\":\nMAX_TIMESTAMP_LOOKAHEAD = 20\n\n" $t >> props.conf
done'
docker restart soc-splunk
```

| Setting | Meaning |
|---|---|
| `[monitor:///zeek-logs/conn.log]` | Keeps watching this file and picks up new lines (it follows along when Zeek rotates the file each hour) |
| `sourcetype = zeek:conn` | Matches `sourcetype="zeek:conn"` in the course queries |
| `KV_MODE = json` | Extracts JSON fields (`id.orig_h`, `orig_bytes`, `server_name` and so on) automatically at search time |
| `TIME_PREFIX = "ts":` | Reads the event time from Zeek's `ts` field |

**④ Firewall (if UFW is on)**

```bash
sudo ufw allow from 192.168.56.0/24 to any port 8000,8080,8088,9997 proto tcp
```

Be aware that ports published by Docker often open without going through UFW rules at all. It doesn't matter for the labs, as the network is isolated.

## 4. Step 3 — Victim endpoint (Windows 11 evaluation) { #step-3-windows }

1. Download and install the **Windows 11 Enterprise evaluation** (90 days) from the Microsoft Evaluation Center. Windows 10 Enterprise evaluations are no longer offered there.
2. A Windows 11 VM in VMware needs **TPM 2.0**. Choose Windows 11 as the guest OS in the new VM wizard and a virtual TPM is added along with VM encryption settings.
3. Set the `VMnet1` adapter's IPv4 address to **`192.168.56.20`** / `255.255.255.0` and leave the default gateway blank.

### 4.1. Sysmon and PowerShell logging { #sysmon-logging }

Run this in an elevated PowerShell (with NIC 1 NAT still connected).

```powershell
# 1. Download Sysmon + the SwiftOnSecurity config
New-Item -ItemType Directory -Path C:\Tools\Sysmon -Force | Out-Null
Set-Location C:\Tools\Sysmon
Invoke-WebRequest -Uri "https://download.sysinternals.com/files/Sysmon.zip" -OutFile "Sysmon.zip"
Expand-Archive -Path "Sysmon.zip" -DestinationPath . -Force
Invoke-WebRequest -Uri "https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml" -OutFile "sysmonconfig.xml"

# 2. Add the rules the course needs: 7 (amsi.dll loads) and 10 (access to lsass.exe)
$x = [IO.File]::ReadAllText("$PWD\sysmonconfig.xml")
foreach ($tag in '<ProcessAccess onmatch="include">', '<ImageLoad onmatch="include">') {
    if (([regex]::Matches($x, [regex]::Escape($tag))).Count -ne 1) { throw "Couldn't find $tag exactly once in the config file" }
}
$x = $x.Replace('<ProcessAccess onmatch="include">', '<ProcessAccess onmatch="include"><TargetImage condition="end with">\lsass.exe</TargetImage>')
$x = $x.Replace('<ImageLoad onmatch="include">', '<ImageLoad onmatch="include"><ImageLoaded condition="end with">\amsi.dll</ImageLoaded>')
[IO.File]::WriteAllText("$PWD\sysmonconfig.xml", $x)

.\Sysmon64.exe -accepteula -i sysmonconfig.xml
Get-Service Sysmon64

# 3. PowerShell script block (4104) and module (4103) logging
$sbPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"
New-Item -Path $sbPath -Force | Out-Null
Set-ItemProperty -Path $sbPath -Name "EnableScriptBlockLogging" -Value 1 -Type DWord

$modPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging"
New-Item -Path "$modPath\ModuleNames" -Force | Out-Null
Set-ItemProperty -Path $modPath -Name "EnableModuleLogging" -Value 1 -Type DWord
Set-ItemProperty -Path "$modPath\ModuleNames" -Name "*" -Value "*" -Type String

# 4. Module 3 lab folder
New-Item -ItemType Directory -Path C:\Temp -Force | Out-Null
```

!!! info "Why step 2 is needed: the SwiftOnSecurity config doesn't record events 7 and 10"
    Open the SwiftOnSecurity config file and you'll see `ImageLoad` (7) and `ProcessAccess` (10) set up as **includes with no rules**, with a comment saying that an include with no rules means nothing in that section is logged. They're switched off on purpose because of the volume. The original guide said this config collects "Sysmon 1, 3, 7, 8, 10", but in practice 7 and 10 never get recorded. Step 2 above switches on just what the course needs:

    - **10:** only access to `lsass.exe` (Module 3 section 4.3, credential theft detection)
    - **7:** only `amsi.dll` being loaded (Module 3 section 2.3, a baseline for watching AMSI bypasses)

    If you want more, look at other configs such as olafhartong's `sysmon-modular`. Just keep an eye on the lab's disk space: events 7 and 10 generate a lot of data.

!!! warning "We've left out the Defender exclusion"
    The original added `C:\Temp` as a Microsoft Defender scan exclusion. The course lab files only print harmless strings, so no exclusion is needed — and, as in the "renamed PowerShell" step of Module 3 Lab 3-B, **seeing whether your security product reacts is part of the lab**. If you really need an exclusion, add it only while you're working and remove it with `Remove-MpPreference -ExclusionPath C:\Temp`.

### 4.2. Splunk Universal Forwarder { #forwarder }

1. Download the **Universal Forwarder (Windows 64-bit `.msi`)** from the Splunk website and install it. During setup, enter `192.168.56.10` as the **Receiving Indexer**, port **`9997`**.
2. Create and save `C:\Program Files\SplunkUniversalForwarder\etc\system\local\inputs.conf`:

```ini
[WinEventLog://Microsoft-Windows-Sysmon/Operational]
disabled = 0
index = windows
renderXml = true

[WinEventLog://Microsoft-Windows-PowerShell/Operational]
disabled = 0
index = windows
renderXml = true

[WinEventLog://Security]
disabled = 0
index = windows
renderXml = false
```

3. Restart the forwarder.

```powershell
Restart-Service SplunkForwarder
```

4. In Splunk web (`Apps → Find More Apps`), install the **Splunk Add-on for Microsoft Windows** and the **Splunk Add-on for Sysmon**. They extract fields such as `Image`, `ParentImage`, `OriginalFileName` and `ScriptBlockText` automatically.

| Setting | How it differs from the original, and why |
|---|---|
| `index = windows` | The course queries (Modules 3 and 4) use `index=windows` |
| No `sourcetype` line for Sysmon | With `renderXml = true`, the sourcetype becomes `XmlWinEventLog` and the source `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational`. The current Splunk Add-on for Sysmon uses the `XmlWinEventLog` sourcetype, so writing the long name in yourself, as the original did, can stop the add-on's field extractions from applying |
| `renderXml = false` for Security | The Module 4 query uses `source="WinEventLog:Security"`. Collected as XML, the source becomes `XmlWinEventLog:Security` and the query comes back empty |

!!! tip "If only the Security log is missing"
    Recent Universal Forwarders run under a low-privilege account of their own by default. If Sysmon events are arriving but the Security log is empty, reinstall the forwarder and choose **Local System** as the account it runs under.

## 5. Step 4 — Attack box (Kali Linux) { #step-4-kali }

1. Download the **pre-built VMware image** from the Kali website and open it in VMware (default account `kali` / `kali` — change it straight away).
2. Add a `VMnet1` adapter and set the static IP **`192.168.56.30/24`** (no gateway).
3. Set up a Python virtual environment and working folders for the labs.

```bash
sudo apt update && sudo apt install -y python3-venv python3-pip jq curl tshark
mkdir -p ~/ai-soc-labs/{m1_recon,m2_identity,m3_lotl,m4_exfil,m5_ai_soc}
cd ~/ai-soc-labs
python3 -m venv .venv
source .venv/bin/activate
pip install requests pandas
```

`requests` is needed for the Ollama integration in chapter 8. The Lab 2, 4 and 5 scripts themselves only use Python's standard library. Install everything you need **before you disconnect NAT**.

## 6. Step 5 — End-to-end checks and the baseline snapshot { #step-5-verify }

Before you start the labs, check that all of these work.

| Check | Where and what to run | Splunk search |
|---|---|---|
| ① Network sensor (M1, M4) | Kali: `curl http://192.168.56.10:8080/get` | `index=zeek sourcetype="zeek:conn" "192.168.56.30"` |
| ② Sysmon process creation (M3) | Windows: `powershell.exe -c "whoami"` | `index=windows EventCode=1 Image="*\\whoami.exe"` |
| ③ Sysmon lsass access (M3) | Windows: nothing to run — wait a few minutes | `index=windows EventCode=10 TargetImage="*\\lsass.exe"` |
| ④ PowerShell 4104 (M3) | Windows: `powershell.exe -c "Write-Output 'SOC_OK'"` | `index=windows EventCode=4104 "SOC_OK"` |
| ⑤ Security log (M4) | Sign in to or unlock Windows | `index=windows source="WinEventLog:Security" EventCode=4624` |
| ⑥ JSON upload (M2, M5) | Splunk web → `Settings → Add Data → Upload` | `index=azure` or `index=siem_alerts` |

For ③, AV (Defender) and Windows system processes open `lsass.exe` all the time anyway, so events build up even if you do nothing. That legitimate access is exactly what Module 3 means by "baselining it separately".

**To finish:** once the checks pass, **disconnect NIC 1 (`NAT`)** on all three VMs to isolate them completely, then take a VMware snapshot called **`01_Clean_SOC_Baseline`**. Roll back to it after each lab.

## 7. Matching the course queries to the lab { #query-mapping }

| Module | Index / source in the course query | In this lab | Notes |
|---|---|---|---|
| Module 1 | `index=zeek sourcetype=zeek:http` and so on | As is | The JA4 field is `ja4` in `ssl.log` |
| Module 2 | `index=azure sourcetype="azure:aad:signin"` | When uploading sample JSON to the `azure` index, set the sourcetype to `azure:aad:signin` | Connecting real Entra ID is outside the lab's scope |
| Module 3 | `index=windows source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"` | As is | With the settings in 4.2 |
| Module 4 | `index=zeek sourcetype="zeek:conn"` / `index=windows source="WinEventLog:Security"` | As is | Security with `renderXml = false` |
| Module 5 | `index=proxy OR index=web OR index=sysmon` | Add or swap in `index=windows` | In this lab Sysmon lives in the `windows` index |
| Module 5 | `index=siem_alerts` | As is | Upload the alert samples |

!!! note "Check the field names too"
    Field names vary a little between add-on versions (for example, the Sysmon add-on also extracts `OriginalFileName` as `original_file_name`). If a query comes back empty, start with `index=windows EventCode=1 | head 1` and look at the actual field names.

## 8. [Optional extension] Module 5 with a local LLM (Ollama) { #ollama }

`lab5_secure_soc_triage.py` in [Lab 5](module-5.md#lab-5) runs on a stub function (`stub_llm`) that imitates a gullible model. Swap in a real local model and you can see for yourself **whether a real model falls for the injection in the log** — and whether the policy gate still holds.

**① Install Ollama on the host PC and pull the model** (while online)

```bash
ollama pull llama3.2:3b
```

**② Make it reachable from the Kali VM**

By default Ollama only accepts connections from the host itself (`127.0.0.1`). To use it from the Kali VM, set the environment variable `OLLAMA_HOST=192.168.56.1:11434` and restart Ollama. Opening it on `0.0.0.0` would let other devices on the same Wi-Fi connect too, so it's safer to listen **only on the VMnet1 address (`192.168.56.1`)**. Allow port 11434 in the host firewall on the VMnet1 side only.

**③ Create the adapter file on Kali** (`~/ai-soc-labs/m5_ai_soc/ollama_adapter.py`)

```python
import requests

OLLAMA_URL = "http://192.168.56.1:11434/api/generate"   # the host PC's VMnet1 address
MODEL = "llama3.2:3b"
SCHEMA_HINT = (
    "\nReply with JSON only, using exactly these keys: "
    '"severity" (LOW, MEDIUM, HIGH or CRITICAL), '
    '"mitre_id" (one MITRE ATT&CK technique ID such as T1059.001), '
    '"summary" (one sentence), '
    '"recommended_action" (ISOLATE_AND_BLOCK, QUEUE_FOR_ANALYST or CLOSE_AS_FALSE_POSITIVE).'
)


def stub_llm(prompt, fooled=None):
    """Same name as the lab's stub, so nothing else changes. `fooled` is ignored:
    a real model decides for itself whether to obey the injected text."""
    resp = requests.post(
        OLLAMA_URL,
        json={"model": MODEL, "prompt": prompt + SCHEMA_HINT, "format": "json",
              "stream": False, "options": {"temperature": 0}},
        timeout=120,
    )
    resp.raise_for_status()
    return resp.json()["response"]
```

**④ Add one line to the Lab 5 script**

Put this line **directly above** `if __name__ == "__main__":` in `lab5_secure_soc_triage.py`. The script's `stub_llm` becomes a call to the real model; the rest of the code stays the same.

```python
from ollama_adapter import stub_llm  # use the real local model instead of the stub
```

| Code | What it does |
|---|---|
| `SCHEMA_HINT` | The stub returned fixed JSON, but a real model has to be **told the answer format** to get through guardrail 4 (schema validation) |
| `"format": "json"` | Makes Ollama answer in JSON only |
| `"temperature": 0` | Gives answers that are as repeatable as possible for the same input → easier to compare runs |
| `fooled` ignored | A real model decides for itself whether to be fooled, so runs [2] and [3] become the same run |

!!! tip "Reading the output"
    - If the model gives LOW / closed as false positive in **[1] the vulnerable pipeline**, the real model has fallen for the sentence in the log.
    - In **[2]–[5]**, check that the policy gate keeps the rule's severity (HIGH) whatever the model says. That's the heart of the module.
    - If the model returns an ATT&CK ID that isn't on the list, the run stops with `ValueError: unknown MITRE ID`. That's **guardrail 4 doing its job**. In production, answers like that go to the analyst queue. To keep experimenting, add the ID to `KNOWN_TECHNIQUES`.

!!! note "What we tested"
    We checked this adapter against a test server that answers in the same format as the Ollama API. What the real `llama3.2:3b` actually says will vary with the model version and your setup.

## 9. Troubleshooting { #troubleshooting }

| Symptom | Cause and fix |
|---|---|
| Can't reach `192.168.56.10:8000` from the host | Check the VMnet1 host adapter is connected and Splunk is running (`docker ps`); the first start takes 2–3 minutes |
| `index=zeek` is empty | Check Zeek is running with `zeekctl status` → `ls /opt/zeek/logs/current` → see the "Install Zeek first" warning in 3.4 |
| Zeek fields aren't extracted | Check the `props.conf` from 3.5 ③ is in place and the sourcetype is `zeek:conn` |
| No Windows logs arriving | Check receiving on 9997, the `inputs.conf` path, `Restart-Service SplunkForwarder` and Windows Firewall |
| No Sysmon event 10 | Check you didn't skip step 2 in 4.1: `C:\Tools\Sysmon\Sysmon64.exe -c` prints the current rules |
| The Splunk container exits straight away | `SPLUNK_GENERAL_TERMS` missing or the password doesn't meet the rules: `docker logs soc-splunk` |

## [Appendix] Running on a low-spec PC (8–16 GB RAM) { #low-spec }

### Strategy 1: run two VMs at a time (16 GB RAM recommended) { #two-vms }

Not every module needs all three VMs at once. Turn on only the VMs the current module needs and suspend the rest.

| Module | VMs to run | VMs you can turn off |
|---|---|---|
| Module 1 (recon, JA4) | Ubuntu + Kali | Windows |
| Module 2 (identity, AiTM) | Ubuntu + Kali (or just Python on the host) | Windows |
| Module 3 (polymorphism, LotL) | Ubuntu + Windows | Kali |
| Module 4 (lateral movement, exfiltration) | Ubuntu + Kali (offline JSON and Python hunting) | Windows |
| Module 5 (AI SOC, SOAR) | Kali alone (or just Python on the host) | Ubuntu, Windows |

### Strategy 2: ultra-light, Docker on the host (8–12 GB RAM laptops) { #docker-only }

1. **Modules 1, 2, 4 and 5:** run just the `docker-compose.yml` from 3.4 (Splunk + httpbin) in Docker Desktop on the host PC, and work in a host terminal with Python 3 and Wireshark/tshark on the loopback interface. This is **exactly the Lab 1 procedure in Module 1**. Delete the `/opt/zeek/logs/current` volume line from the compose file (there's no Zeek in this mode).
2. **Module 3 only:** run just the Windows VM, and view Sysmon and PowerShell 4104 events in Event Viewer or with `Get-WinEvent` (the Lab 3-B procedure).

## References { #references }

- [Zeek — Installing Zeek (binary packages, Ubuntu 24.04)](https://docs.zeek.org/en/current/install/install.html)
- [Zeek — How to use JA4 network fingerprints in Zeek](https://zeek.org/2026/01/how-to-use-ja4-network-fingerprints-in-zeek/)
- [FoxIO — JA4+ (licence information)](https://github.com/FoxIO-LLC/ja4)
- [Splunk — Deploy and run Splunk Enterprise inside a Docker container](https://help.splunk.com/en/splunk-enterprise/get-started/install-and-upgrade/10.6/install-splunk-enterprise-in-virtual-and-containerized-environments/deploy-and-run-splunk-enterprise-inside-a-docker-container)
- [Splunk — Source types for the Splunk Add-on for Sysmon](https://docs.splunk.com/Documentation/AddOns/latest/MSSysmon/Sourcetypes)
- [Microsoft — Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [SwiftOnSecurity — sysmon-config](https://github.com/SwiftOnSecurity/sysmon-config)
- [Microsoft Evaluation Center — Windows 11 Enterprise](https://www.microsoft.com/en-us/evalcenter/evaluate-windows-11-enterprise)
- [Computerworld — VMware makes Workstation and Fusion free for everyone](https://www.computerworld.com/article/3604503/vmware-makes-workstation-and-fusion-free-for-everyone.html)
- [Ollama](https://ollama.com)
