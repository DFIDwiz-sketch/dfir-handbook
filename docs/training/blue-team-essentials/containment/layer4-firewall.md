---
title: "Layer 4 and Host-Firewall Containment — Port and Protocol Blocks, Default Outbound Deny, and Surgical PowerShell Firewall Rules"
tags:
  - training
  - blue-team
  - soc
  - incident-response
  - containment
  - windows
  - powershell
---

# Layer 4 and Host-Firewall Containment — Port and Protocol Blocks, Default Outbound Deny, and Surgical PowerShell Firewall Rules { #layer4-firewall }

!!! abstract "What this page covers"
    One layer up from the previous page: **Layer 4**, where you block by **protocol and port number**. It covers when a port block is easy (malware on an unusual port such as 4444 or 6667) and when it's useless (malware on 80 or 443, sharing the door with all your real traffic); doing it **on the network** (firewall rules and router ACLs, one central change for everyone) versus **on the host** (Windows and Linux built-in firewalls, which travel with the device but can be undone by an attacker with admin rights). Then the **preemptive** version, which is one of the most valuable policies an organisation can have: **default outbound deny**, with the internet reachable only through approved paths such as a proxy, plus **protocol enforcement** on the ports you do allow, filtering between zones and hosts, and low-volume host-firewall logging as free internal visibility — with a worked egress policy and the deny log lines it produces. The second half is hands-on **host-firewall containment with PowerShell**: `New-NetFirewallRule` taken apart parameter by parameter, what PowerShell prints back, how to run it remotely, how to verify and remove it, how to cut **one program** off from one port while leaving the rest of the machine working (the "malware injected into a process you can't kill" case), a "poor man's isolation" for hosts with no EDR, the Linux `nftables` equivalent, and the Windows events (4946, 4948, 5157) that prove the block is working — or that someone is fighting it. The 2026 view covers next-generation firewalls and cloud egress, QUIC, nftables, centrally managed host firewalls and Group Policy settings that silently ignore local rules.

!!! note "Labels"
    **[Supplement]** = practical material you need to know, **[Correction]** = a commonly repeated claim that is wrong or outdated, **[Changed]**/**[Caution]** = what has changed recently and what is risky to do the old way. The organisation (Saltbush Freight), hostnames, usernames, case numbers, program names, file paths, IPs, counts and all timings are invented for illustration (documentation and private IPs). Router commands are Cisco IOS-style. Public tools, standards and reports are named only to describe what they do.

## The 8 key points { #key-points }

1. **Layer 4** blocks key on the **transport protocol** (TCP, UDP, ICMP type/code) and the **port number**. They are a different tool from IP blocks: they stop a *kind* of traffic wherever it goes, rather than traffic to a *place*.
2. A port block is **easy and safe** when malware uses an unusual port nothing legitimate needs (4444 is the default for a well-known exploitation framework's handler; 6667 is IRC). It's **impossible** to block 80 or 443 wholesale — the malware is hiding among your real web traffic.
3. **Network-based** port blocks (firewall rules, router ACLs) cover every device behind them with one central change. Router ACLs can act as firewalls, but router changes are best made by the people who run the routers.
4. **Host-based** port blocks (Windows Firewall, Linux nftables/iptables) **travel with the device** and can be pushed remotely — but if the malware runs with admin rights, the host may not faithfully keep the block.
5. Almost everyone denies unsolicited **inbound** traffic by default. The real win is **default outbound deny**: only approved paths (for example, only the proxy's address on 80/443) may reach the internet. Most malware then can't call home, and its failures show up as **firewall denies** — an alert for free.
6. On the ports you allow, add **protocol enforcement** (a next-generation firewall checking that traffic on port 80 is really HTTP), and filter **between zones** and **between hosts**, not only at the internet edge.
7. Even without host-firewall blocking policies, **low-volume host-firewall logging** of inbound and outbound connections is cheap, free internal visibility for chasing lateral movement.
8. With PowerShell's **`New-NetFirewallRule`<strong> you can block a port for a whole machine or, surgically, for </strong>one program** — the right tool when malware sits inside a process you can't afford to kill. Verify it, give it a clear name, record the 4946 that proves it, and watch for the 4948 that undoes it.

## Why this matters in a SOC { #why }

Port blocks are the oldest containment trick in the book and still among the most useful, for two reasons. First, they are **fast and low-risk when the port is unusual**: if a reverse shell is connecting out on TCP 4444 and nothing in your estate has ever legitimately used outbound 4444, a firewall rule closes that door for everyone in a minute without breaking anything. Second, the **host-based** version is the most precise network control there is: you can stop exactly one program on exactly one machine from using exactly one port, and leave the user, the server and every other application untouched. When the business says "you can't isolate that server, payroll runs on it tonight", that precision is what lets you contain anyway.

The preemptive version matters even more. An organisation with a default-outbound-deny policy turns most commodity malware's first move — "connect out to my server" — into a failure **and** an alert. Many of the incidents a SOC handles would be smaller, or never happen, if outbound traffic were treated with the same suspicion as inbound.

## Containment at Layer 4 { #layer4 }

An analogy: Layer 3 blocking is like refusing all mail to or from one street address. Layer 4 blocking is like bricking up **one numbered door** in your own building — door 4444 — so that nobody inside can use it to reach anyone, wherever they're going. If the troublemaker always uses door 4444, that's perfect. If they use the main entrance (80/443) along with everyone else, bricking it up would stop the whole building.

Technically, Layer 4 gives you these handles:

| Handle | Examples | Typical use |
| --- | --- | --- |
| Protocol | TCP, UDP, ICMP, GRE | Block a tunnelling protocol you don't use |
| Destination port | TCP 4444, TCP 6667, UDP 53 to anything but your resolvers | Block a C2 or tunnelling channel |
| Source port | Rarely useful for containment | — |
| ICMP type/code | Echo request (type 8) | Limit ping sweeps or ICMP tunnelling |

**When a port block works.** Attackers often run command and control on a port that doesn't match the protocol or that nothing else in your network uses (non-standard port, **T1571**), or use their own protocol straight over TCP or UDP (non-application layer protocol, **T1095**). Before blocking, run the same **historical check** you would for a domain: did any host legitimately use this port outbound in the last 30 days? If the only users are the infected hosts, the block is close to free.

**When it doesn't.** Malware that speaks HTTPS on 443 (application layer protocol: web protocols, **T1071.001**) shares the port with every browser in the building. Blocking 443 wholesale is not containment, it's an outage. For that traffic you need a block keyed on something else — the destination (Layer 3), the name or URL (application layer), or the program (host-based, below).

### Network-based: firewall rules and router ACLs { #network-l4 }

On a network firewall, a port block is one rule:

```text
# rule  action  proto  source  destination  dport  log  expires     comment
  20    deny    tcp    any     any          4444   yes  2027-03-01  IR-4720 reverse shell port
  21    deny    tcp    any     any          6667   yes  never       IRC not used by the business
```

Rule 20 stops outbound TCP 4444 to any destination for every device behind the firewall; because the port is unusual, it doesn't need to know the attacker's IP, so it keeps working when the attacker moves server. Rule 21 is a permanent hygiene block — there's no business use for IRC at Saltbush, so it never expires. The `log` column turns every hit into a list of hosts still trying.

Modern routers can also filter on TCP/UDP ports and ICMP types with ACLs:

```text
ip access-list extended IR-4720-L4
 deny   tcp any any eq 4444 log
 deny   tcp any any eq 6667 log
 permit ip any any
!
interface GigabitEthernet0/0/1
 ip access-group IR-4720-L4 out
```

`deny tcp any any eq 4444 log` drops TCP traffic from any source to any destination whose destination port **equals** 4444, and logs it. The final `permit ip any any` keeps the invisible "deny everything" at the end of every ACL from turning the change into an outage (the previous page covered this trap). Whether analysts are trusted to touch router configuration is a separate conversation; most organisations keep a close watch on routers, and changes like this are best made by the router administrators to avoid costly mistakes.

### Host-based: the built-in firewalls { #host-l4 }

Windows and Linux both ship with free, built-in host firewalls that can be driven by remote commands, so a Layer 4 block can be pushed to one machine or a thousand. These blocks have the same strengths and risks as host-based Layer 3 blocks:

- **Strength:** the rule lives on the device, so it protects the device **wherever it is** — office, home, hotel.
- **Risk:** if the device is already under attacker control, especially with administrative privilege, it may not faithfully apply your block for long. The attacker can delete the rule, add an allow rule or turn the firewall off (impair defenses: disable or modify system firewall, **T1562.004**). Treat host blocks on a compromised machine as **tactical** — minutes to hours — and pair them with something the attacker can't touch.

## Preemptive containment at Layer 4 { #preemptive-l4 }

### Default outbound deny { #default-outbound-deny }

Nearly every organisation on earth denies unsolicited **inbound** connections on all ports except the services it offers. The contentious part is **outbound**. Tactical outbound port blocks during an incident are useful, but it is far better to have a **default outbound deny** rule for all ports in the first place, which sidesteps much of the problem.

The best version is: only the approved internet paths may go out, and only from the approved sources. For web traffic, that means **only the proxy's address** may connect out on 80/443; workstations can't reach the internet directly at all.

**Worked example — Saltbush's egress policy, before and after.**

| | Before | After |
| --- | --- | --- |
| Workstations → internet | Any port allowed | **Denied**. Web only via the proxy |
| Proxy → internet | Any port allowed | TCP 80, 443 only (plus UDP 443 if the proxy handles QUIC) |
| Internal DNS resolvers → internet | Any | UDP/TCP 53 (and DNS over TLS 853 if used) to the chosen upstream only |
| Mail relay → internet | Any | TCP 25 only |
| Everything else | Allowed | **Denied and logged** |

What happens to a piece of commodity malware on a workstation after the change:

```text
2026-12-02T09:14:07Z fw01 DENY  tcp 10.20.40.17:51544 -> 198.51.100.61:4444  rule=default-outbound-deny
2026-12-02T09:14:37Z fw01 DENY  tcp 10.20.40.17:51551 -> 198.51.100.61:4444  rule=default-outbound-deny
2026-12-02T09:15:07Z fw01 DENY  tcp 10.20.40.17:51560 -> 198.51.100.61:4444  rule=default-outbound-deny
2026-12-02T09:15:21Z fw01 DENY  tcp 10.20.40.17:51566 -> 198.51.100.61:443   rule=default-outbound-deny
```

Read it field by field: `DENY` is the action; `tcp` the protocol; `10.20.40.17:51544` the workstation and its random source port; `198.51.100.61:4444` the destination and port; `rule=default-outbound-deny` which rule caught it. Then read it as a story: a workstation tried an external host on 4444 **every 30 seconds** — a beacon rhythm — and then fell back to 443, also denied because workstations don't go out directly. The malware's command channel never connected, **and** the deny pattern is itself a high-quality alert: "a workstation repeatedly attempting direct internet connections" has very few innocent explanations once the policy is in place.

If you don't have a proxy or a default-deny rule, a short- or long-term **port block** is your next best bet — provided you know the port isn't used for anything else. Ports like 4444 and 6667 can usually be blocked for all devices, permanently, without consequence. Malware that shares a port with legitimate traffic can't be stopped this way unless the block is targeted at a specific device or program.

### Protocol enforcement on allowed ports { #protocol-enforcement }

Malware can run any protocol it likes over port 80 and hope nobody notices — a home-made binary protocol, an SSH tunnel, a SOCKS proxy (protocol tunnelling, **T1572**). A plain firewall rule "allow TCP 80" can't tell. A **next-generation firewall** (NGFW), or a proxy that terminates the connection, checks that what's on port 80 really **is** HTTP and drops it if not. Combined with "only the proxy may go out", this closes most of the remaining gap.

### Filtering in three places { #three-places }

Outbound filtering isn't only about the internet edge. Apply it:

1. **To the internet** — default outbound deny as above.
2. **Between network zones** — workstations to servers only on the ports they need (the segmentation from the previous page, now at Layer 4: for example, workstation → file server on 445 allowed, workstation → workstation on 445 denied).
3. **Between hosts** — with host firewalls or ACLs, so that even within a zone a workstation doesn't accept SMB or RDP from another workstation.

### Host-firewall logging — free internal visibility { #host-logging }

Outbound deny rules on **host** firewalls are much rarer, because getting the policy right for each device is hard. But even without them, turn on **low-volume, tactical logging** of inbound and outbound connections on each device. After an incident, those logs are an enormous help in chasing lateral movement: they are, in effect, free internal traffic visibility in places your network sensors never see. A dropped inbound SMB attempt from one workstation to another in a host log is exactly the breadcrumb you need. ([Reading the Windows Firewall log](../important-events/firewall-object-access.md#pfirewall-read) walks through the format.)

## PowerShell-based host-firewall containment { #powershell }

Windows Firewall is managed from PowerShell by the `NetSecurity` module. Assuming you can run PowerShell on the target (locally, through your remote-management tooling or over PowerShell remoting), these are the commands for tactical Layer 4 blocking.

### Block one port for the whole machine { #block-port }

```powershell
New-NetFirewallRule -DisplayName "IR-4720 block outbound 4444" -Direction Outbound -Protocol TCP -RemotePort 4444 -Action Block
```

Parameter by parameter:

| Parameter | Value | What it does |
| --- | --- | --- |
| `New-NetFirewallRule` | — | Creates a new rule in the local persistent store (it survives reboots) |
| `-DisplayName` | `"IR-4720 block outbound 4444"` | The human-readable name. Start it with the case number so you can find, audit and remove all your rules later with one wildcard |
| `-Direction` | `Outbound` | Applies to connections this host **starts**. `Inbound` would apply to connections others start to it |
| `-Protocol` | `TCP` | Only TCP. A port filter needs a protocol; without `-Protocol`, `-RemotePort` is rejected |
| `-RemotePort` | `4444` | The port on the **other** end — the attacker's listener. (`-LocalPort` would be this machine's port, used for inbound rules) |
| `-Action` | `Block` | Drop matching traffic. In Windows Firewall, **block rules beat allow rules**, so this wins even if some other rule allows the traffic |

Not specified, so defaults apply: `-Profile Any` (domain, private and public — so the block holds at home and in a hotel), `-Enabled True`, any remote address, any program.

What PowerShell prints back (shortened):

```text
Name                  : {6b1e8f32-4c0a-4b8e-9d1f-2a7c5e9b0d41}
DisplayName           : IR-4720 block outbound 4444
Enabled               : True
Profile               : Any
Direction             : Outbound
Action                : Block
PrimaryStatus         : OK
Status                : The rule was parsed successfully from the store. (65536)
EnforcementStatus     : NotApplicable
PolicyStoreSource     : PersistentStore
PolicyStoreSourceType : Local
```

Read it like this: `Name` is a GUID Windows generated (the internal ID); `Enabled: True` and `Action: Block` are what you asked for; `Profile: Any` confirms it applies on every network type; `PrimaryStatus: OK` and the `Status` line mean the rule was stored and parsed without errors; `PolicyStoreSourceType: Local` says it's a **local** rule — which matters, as the caution box at the end explains, because Group Policy can be configured to ignore local rules.

### Block one port for one program only { #block-program }

```powershell
New-NetFirewallRule -DisplayName "IR-4720 block PayrollSync 8443" -Direction Outbound -Action Block -Protocol TCP -RemotePort 8443 -Program "C:\Program Files\Saltbush\PayrollSync\PayrollSync.exe"
```

The new parameter is `-Program`: the rule now matches only connections made by **that executable** (by full path). Every other program on the machine can still use 8443, and `PayrollSync.exe` can still use every other port. This is the **surgical** containment that only a host-based block can give you.

Why would you need it? Often you don't — you can simply kill the malicious process, or block all traffic from a malicious program. But when malware has **migrated into a legitimate process** (process injection, **T1055**) — `explorer.exe`, a service host, or a business application — killing that process may break something you can't afford to break. A rule that cuts just that program off from just the attacker's port contains the C2 channel and leaves the application running until you can deal with it properly.

### Running it remotely, checking it, removing it { #remote-verify }

```powershell
$s = New-CimSession -ComputerName APP-SRV-12
New-NetFirewallRule -CimSession $s -DisplayName "IR-4720 block PayrollSync 8443" -Direction Outbound -Action Block -Protocol TCP -RemotePort 8443 -Program "C:\Program Files\Saltbush\PayrollSync\PayrollSync.exe"
```

`New-CimSession` opens a management session (over WinRM) to the remote server; every `NetSecurity` cmdlet accepts `-CimSession`, so the rule is created **on the server**, not on your own workstation. (The same is possible with `Invoke-Command -ComputerName ...`, or through an EDR's or endpoint manager's "run script" feature.)

Checking it:

```powershell
Get-NetFirewallRule -CimSession $s -DisplayName "IR-4720*" |
    Format-Table DisplayName, Enabled, Direction, Action

Get-NetFirewallRule -CimSession $s -DisplayName "IR-4720 block PayrollSync 8443" |
    Get-NetFirewallPortFilter | Format-Table Protocol, RemotePort
```

```text
DisplayName                     Enabled Direction Action
-----------                     ------- --------- ------
IR-4720 block PayrollSync 8443     True  Outbound  Block

Protocol RemotePort
-------- ----------
TCP      8443
```

The first command finds all rules for this case by the name prefix (that's why the name starts with the case number). The second pipes one rule into `Get-NetFirewallPortFilter`, which shows the port part of the rule — rules are stored as a core rule plus separate filters for ports, addresses and applications (`Get-NetFirewallApplicationFilter` shows the program).

Is the firewall actually on, and are local rules honoured?

```powershell
Get-NetFirewallProfile -CimSession $s -PolicyStore ActiveStore |
    Format-Table Name, Enabled, DefaultOutboundAction, AllowLocalFirewallRules
```

```text
Name    Enabled DefaultOutboundAction AllowLocalFirewallRules
----    ------- --------------------- -----------------------
Domain     True                 Allow                    True
Private    True                 Allow                    True
Public     True                 Allow                    True
```

`-PolicyStore ActiveStore` shows the policy **actually in force** — local settings merged with Group Policy. `Enabled: True` on all three profiles means the firewall is running. `AllowLocalFirewallRules: True` means rules created locally (like yours) are applied. If it says `False`, Group Policy is telling Windows to **ignore** local rules, and your block exists but does nothing — put it in Group Policy or your endpoint manager instead.

Removing it when the case is closed:

```powershell
Remove-NetFirewallRule -CimSession $s -DisplayName "IR-4720*"
```

### Poor man's isolation for a host without EDR { #poor-mans-isolation }

If a Windows machine has no EDR but you can reach it remotely, the host firewall can approximate isolation: allow only your incident-response paths, then make **block** the default.

```powershell
# 1. allow the paths you need FIRST
New-NetFirewallRule -CimSession $s -DisplayName "IR-4720 allow collector out" -Direction Outbound -Action Allow -Protocol TCP -RemoteAddress 10.50.0.20 -RemotePort 443
New-NetFirewallRule -CimSession $s -DisplayName "IR-4720 allow IR jump host in" -Direction Inbound -Action Allow -Protocol TCP -RemoteAddress 10.50.0.5 -LocalPort 5985
# 2. then make block the default in every profile
Set-NetFirewallProfile -CimSession $s -All -DefaultInboundAction Block -DefaultOutboundAction Block
```

Lines 1 and 2 are **allow** rules for the forensic collector (outbound HTTPS to `10.50.0.20`) and for your own remote management (inbound WinRM on 5985 from the jump host `10.50.0.5`). Line 3 flips the default for all profiles to block, so anything not explicitly allowed — including the C2 — is dropped. Order matters: do it the other way round and you cut off your own session. Note that this uses **default** actions, not block rules: a block rule would override your allow rules, but a default only applies when no rule matches. And remember it is still a host control on a compromised machine — an attacker with admin rights can reverse it, so watch for the events below and treat it as a bridge to proper isolation or rebuild.

### The Linux equivalent — nftables { #nftables }

On current Linux distributions the kernel firewall is **nftables** (the older `iptables` command often runs on top of it). A tactical outbound port block in its own table, so it doesn't disturb the existing rule set:

```bash
nft add table inet ir
nft add chain inet ir out '{ type filter hook output priority 0; policy accept; }'
nft add rule inet ir out tcp dport 4444 counter drop comment \"IR-4720\"
nft list table inet ir
```

Line by line: `add table inet ir` creates a table called `ir` for both IPv4 and IPv6 (`inet`). `add chain ... hook output` attaches a chain to locally generated outbound traffic, with `policy accept` so everything not matched still flows. `add rule ... tcp dport 4444 counter drop` drops outbound TCP to port 4444 and counts the hits, tagged with the case number. `list table` shows the result:

```text
table inet ir {
	chain out {
		type filter hook output priority filter; policy accept;
		tcp dport 4444 counter packets 12 bytes 720 drop comment "IR-4720"
	}
}
```

`counter packets 12` tells you the malware has already tried twelve times since the rule went in. Rules made this way are not saved across a reboot unless you add them to the system's nftables configuration. (The older form, `iptables -A OUTPUT -p tcp --dport 4444 -j DROP`, does the same.) Unlike Windows Firewall, nftables has no built-in "this program only" match; the closest is matching the owning user (`meta skuid`), or using EDR.

### Proof — and warning signs — in Windows events { #events }

Every host-firewall containment step should leave evidence in the case record, and the same events tell you if the attacker is fighting back. With "Audit MPSSVC Rule-Level Policy Change" and "Audit Filtering Platform Connection" enabled:

| Event | Meaning | When it fires | Why it matters in containment |
| --- | --- | --- | --- |
| **4946** | A rule was added to the Windows Firewall exception list | Any new firewall rule — yours, an installer's or an attacker's | Proof your block went in (rule name, time) |
| **4947** | A rule was modified | An existing rule changed | Someone may be weakening your block |
| **4948** | A rule was deleted | A rule was removed | On a contained host, outside your own clean-up, this is a red flag (**T1562.004**) |
| **4950** | A firewall setting was changed | Profile settings such as enabled/disabled or default actions changed | The firewall being switched off |
| **5157** | The Windows Filtering Platform blocked a connection | A connection matched a block rule | Proof your block is **catching** something — and which program tried |

A 5157 after your program rule, field by field:

```text
EventID:              5157
TimeCreated:          2026-12-02T10:41:15Z
Computer:             APP-SRV-12.corp.saltbush.example
ProcessID:            4120
Application Name:     \device\harddiskvolume3\program files\saltbush\payrollsync\payrollsync.exe
Direction:            Outbound
Source Address:       10.40.2.12
Source Port:          50612
Destination Address:  198.51.100.40
Destination Port:     8443
Protocol:             6
Layer Name:           Connect
```

`Application Name` shows the program (in the kernel's device-path form, not `C:\`) — it's `PayrollSync.exe`, as expected, so the injected code is still trying. `Direction: Outbound` and `Destination Address/Port` show the C2 attempt was stopped. `Protocol: 6` is TCP (17 would be UDP). `Layer Name: Connect` means the block happened when the connection was being set up — nothing got through. A steady stream of these is good news: the channel is contained, and its rhythm tells you the malware is alive. ([Filtering Platform events](../important-events/firewall-object-access.md#wfp-ids) covers 5156/5157/5152 in more detail.)

## A worked incident — the process you can't kill { #worked-example }

**Situation.** 10:20 UTC, Tuesday. Saltbush's EDR flags `APP-SRV-12`, the payroll integration server: code injected into `PayrollSync.exe` (**T1055**) is making TCP connections to `198.51.100.40` on port 8443 every 60 seconds (**T1571**). `PayrollSync.exe` legitimately connects to the payroll provider at `203.0.113.15` on 443. Tonight's payroll run starts at 16:00 and must finish by 19:00; the business owner says the server can't go offline before then. The EDR's isolation would cut the provider connection too.

**Options, scored:**

| Option | Stops C2 | Payroll keeps running | Attacker can undo | Verdict |
| --- | --- | --- | --- | --- |
| Kill `PayrollSync.exe` | ✅ until restarted | ❌ | Re-injects on restart | Breaks payroll |
| EDR isolate the server | ✅ | ❌ | ❌ | Best — but not until 19:00 |
| Perimeter: deny any → `198.51.100.40` | ✅ for that IP | ✅ | Moves to a new IP | Good layer, not enough alone |
| Perimeter: deny TCP 8443 outbound from the server subnet | ✅ for that port | ✅ (provider uses 443) | Moves to another port | Good layer; historical check shows no legitimate 8443 from this subnet |
| Host rule: block `PayrollSync.exe` → 8443 | ✅ | ✅ | ✅ if it gains admin | Surgical, tactical |
| Host rule: allow `PayrollSync.exe` only to `203.0.113.15:443` | ✅ any new C2 too | ✅ | ✅ if it gains admin | Stronger, needs care |

**Plan:**

| Time (UTC) | Action | Why |
| --- | --- | --- |
| 10:26 | Perimeter rules: deny any → `198.51.100.40`, deny TCP 8443 out from server subnet, both logged | Network layers the attacker can't touch from the server |
| 10:28 | Host rule `IR-4720 block PayrollSync 8443` via `-CimSession`; record 4946 | Belt and braces on the host itself |
| 10:30 | Hunt: any other host connecting to `198.51.100.40` or out on 8443 in 30 days? | Scope — answer: none |
| 10:41 → | Watch 5157s (C2 attempts being blocked) and alert on any 4947/4948/4950 on `APP-SRV-12` | Confirms containment holds; flags tampering |
| 19:05 | Payroll run complete → EDR isolation, memory capture, rebuild | Move from tactical to full containment and eradication |

The 5157 events kept arriving every 60 seconds until isolation — the C2 never connected — and no 4948 appeared. The business got its payroll run; the SOC never lost control of the channel. That trade is exactly what the host-based, program-scoped block is for.

## The 2026 view { #trends }

!!! success "[2026 Current] Still valid"
    Port blocks for unusual ports, the impossibility of blocking 80/443 wholesale, network versus host trade-offs, default outbound deny with egress only through approved paths, protocol enforcement, filtering between zones and hosts, host-firewall logging, and the `New-NetFirewallRule` commands themselves (including `-Program` and `-CimSession`) all work as described. Default outbound deny remains one of the highest-value, lowest-cost controls an organisation can adopt.

!!! info "[Changed] What has changed"
    - **"Approved egress path" now often means a cloud service.** With remote work, the proxy is frequently a security service edge (SSE) / secure web gateway reached through an agent on the device, so "only the proxy may go out" is enforced on the laptop wherever it is.
    - **QUIC (HTTP/3) runs over UDP 443.** Many organisations block outbound UDP 443 so browsers fall back to TCP, where the proxy or NGFW can inspect the traffic; if your proxy supports QUIC, allow it only to the proxy.
    - **NGFW application identification is standard**, so "is this really HTTP on port 80?" is a default feature, not an add-on. Encryption limits what it can see without TLS inspection.
    - **nftables** is the default packet-filtering framework on current major Linux distributions; `iptables` commands commonly run through a compatibility layer on top of it.
    - **Host firewalls are increasingly managed centrally** — by Group Policy, Intune/endpoint managers or the EDR console — and many EDR products offer their own firewall or "network protection" policies. A tactical local rule may conflict with, or be overwritten by, central policy.
    - Newer Microsoft documentation often calls the built-in firewall simply "Windows Firewall"; the `NetSecurity` cmdlets are unchanged. The documentation link for `New-NetFirewallRule` moved from docs.microsoft.com to learn.microsoft.com.

!!! warning "[Caution] What is wrong or risky to do the old way"
    - **Check `AllowLocalFirewallRules`.<strong> If Group Policy sets "Apply local firewall rules" to No, your locally created block rule is stored but </strong>ignored**. Verify with `Get-NetFirewallProfile -PolicyStore ActiveStore`, and use central policy if needed.
    - **Don't trust a host block on a compromised host for long.** Watch for 4947, 4948 and 4950; pair it with a network block and move to isolation or rebuild.
    - **Don't lock yourself out.** Add allow rules for your management and collection paths **before** setting default outbound/inbound to block.
    - **`-Program` matches a path, not an identity.** If the malware copies itself elsewhere or injects into a different process, the rule no longer applies. Combine it with a destination or port block.
    - **Don't block common ports wholesale** (80, 443, 53) in the name of containment — scope the block by host, program or destination.
    - **Don't forget IPv6 and UDP.** Specify both TCP and UDP where the malware might use either, and make sure the rule (or network ACL) covers IPv6 traffic too.
    - **Make tactical rules expire.** Name them with the case number and remove them at case close; forgotten "temporary" rules become tomorrow's mystery outage.

## Practice questions { #quiz }

### Question 1

A reverse shell on one workstation connects out to `203.0.113.88` on TCP 4444. A colleague says, "Just block outbound 4444 on the perimeter firewall for everyone." Another says, "No — block the IP." Which would you do, and what would you check first?

??? success "Answer and explanation"
    **Both, layered — after a historical check.** First check whether any host has legitimately used outbound TCP 4444 in the last 30 days, and whether anything legitimate talks to `203.0.113.88`. If 4444 is used only by infected hosts (very likely), a perimeter **port** block is cheap and robust: it keeps working when the attacker moves to a new server IP and protects every device behind the firewall. The **IP** block adds protection if the attacker switches port while keeping the server. Log both so hits reveal other infected hosts. Then add host-based containment for the known victim (EDR isolation, or a host-firewall rule if there's no EDR), because perimeter rules don't follow a laptop home. Long-term, a default-outbound-deny policy would have stopped this connection without anyone writing a rule.

### Question 2

Explain, parameter by parameter, what this command does, and name one situation where you'd prefer it over isolating the host: `New-NetFirewallRule -DisplayName "IR-4801 block svc 9001" -Direction Outbound -Action Block -Protocol TCP -RemotePort 9001 -Program "C:\Apps\Inventory\InvSvc.exe"`

??? success "Answer and explanation"
    It creates a persistent Windows Firewall rule named "IR-4801 block svc 9001" (case-numbered so it can be found and removed later) that applies to connections **started by this host** (`-Direction Outbound`), **drops** them (`-Action Block`, which overrides any allow rule), but only when they are **TCP** (`-Protocol TCP`) to **port 9001 on the remote side** (`-RemotePort 9001`) **and** made by the program `C:\Apps\Inventory\InvSvc.exe` (`-Program`). With no `-Profile`, it applies on all network profiles. Every other program can still use 9001, and `InvSvc.exe` can still use every other port. You'd prefer it when malicious code is running **inside** `InvSvc.exe` (for example by injection) and the business can't tolerate killing that process or isolating the server — the rule cuts the C2 channel and leaves the service working. It's tactical: confirm the 4946, watch for 5157s (blocked attempts) and for 4947/4948/4950 (tampering), add a network-level block too, and plan full isolation or rebuild.

### Question 3

Your manager asks why the SOC is pushing for a default outbound deny policy "when we already block known-bad IPs." Give the case in a few sentences, including what it does for detection.

??? success "Answer and explanation"
    A known-bad IP list only stops attacks you already know about, and attackers change infrastructure constantly. **Default outbound deny** flips the model: only approved paths (for example, only the proxy on 80/443, only the resolvers on 53, only the mail relay on 25) may reach the internet, and everything else is dropped. That stops most commodity malware from ever reaching its command server — on any port, at any IP — and forces web traffic through the proxy, where names, URLs and content can be inspected and blocked. It also improves **detection**: every failed attempt is a firewall deny, and "a workstation repeatedly trying to connect directly to the internet" is a high-fidelity alert with few innocent explanations once the policy is in place. Pair it with protocol enforcement on the allowed ports so tunnels over 80/443 don't slip through, and with internal filtering between zones and hosts.

## Related { #related }

- [Physical, Layer 2 and Layer 3 Containment](layer2-layer3.md) — finding devices, quarantine VLANs, IP blocks and null routes
- [Containment and the Trust to Act](containment-trust.md) — choosing and layering blocks; historical checks
- [Firewall and object-access events](../important-events/firewall-object-access.md) — pfirewall.log, 5156/5157/5152, 4946–4950, iptables/nftables logs
- [Host firewalls](../endpoint-defense/vbs-firewall-antivirus.md#host-firewalls) — profiles, default-deny and tactical logging
- [Process injection](../../../adversary/process-injection.md) — why malware ends up inside a process you can't kill
- [SOAR use cases and tools](../automation/use-cases-tools.md) — automating blocking with approvals and expiry
