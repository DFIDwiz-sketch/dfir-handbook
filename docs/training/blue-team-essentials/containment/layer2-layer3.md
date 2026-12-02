---
title: "Physical, Layer 2 and Layer 3 Containment — Finding the Device, Switch Ports and Quarantine VLANs, Preemptive Segmentation, and IP Blocks and Blackhole Routes"
tags:
  - training
  - blue-team
  - soc
  - incident-response
  - containment
  - network-security
---

# Physical, Layer 2 and Layer 3 Containment — Finding the Device, Switch Ports and Quarantine VLANs, Preemptive Segmentation, and IP Blocks and Blackhole Routes { #layer2-layer3 }

!!! abstract "What this page covers"
    The previous page decided **whether** and **where** to contain. This page starts the technical toolbox, working up the network stack from the bottom. First, **checking every layer**: for each attack, ask which layer it lives on and which layer gives you the cleanest block. Then **physical isolation** — pulling the cable — and the unglamorous skill it depends on: getting from an IP address to a MAC address, a switch port, a wall jack and a room, step by step with DHCP, `show mac address-table` and CDP output; why you **don't switch the machine off**; and why an air gap is just a very slow network. Then **Layer 2 containment**: shutting a switch port, moving it into a **quarantine VLAN** whose ACL only lets incident-response tools in, and the DHCP-reservation trick, each with the commands explained line by line and what the switch shows afterwards. Then the **preemptive** Layer 2 controls that stop the next outbreak before it starts — segmentation (and why a VLAN on its own filters nothing), one "dirty" VLAN per legacy device, **private VLANs**, 802.1X/NAC/MACsec, **port security** against CAM-table flooding, and the management, control and data planes. Finally **Layer 3 containment**: firewall blocks on the infected host versus on the malicious destination, host versus network firewalls, router ACLs and **null routes** (source and destination blackholing), with a worked incident on an un-agentable legacy PC that ties it all together. The 2026 view covers EDR "contain device/contain IP" features, NAC change-of-authorisation, microsegmentation guidance, MAC randomisation, cloud security groups and IPv6.

!!! note "Labels"
    **[Supplement]** = practical material you need to know, **[Correction]** = a commonly repeated claim that is wrong or outdated, **[Changed]**/**[Caution]** = what has changed recently and what is risky to do the old way. The organisation (Saltbush Freight), hostnames, usernames, case numbers, domains, IPs, MAC addresses (from the documentation range `00-00-5E-00-53-xx`), switch names, counts and all timings are invented for illustration. Switch and router commands are Cisco IOS-style because that syntax is the most widely recognised; other vendors have equivalents with different words. Public tools, standards and reports are named only to describe what they do or say.

## The 8 key points { #key-points }

1. Think about a network block **layer by layer** — physical, link (Layer 2), network (Layer 3), transport (Layer 4), application. Almost every attack can be stopped somewhere; the skill is picking the layer that stops **this** attack with the least collateral damage.
2. **Physical isolation** (unplug it) is the surest containment, but only works if someone can **find** the device. That means a practised path from IP → MAC → switch port → jack → room, built from DHCP logs, switch MAC tables, neighbour discovery and jack labels.
3. When you isolate for forensics, **don't shut the machine down**: unplug the network and leave it running, or hibernate a laptop that must travel, so the contents of memory survive.
4. **Layer 2 containment** — shut the switch port, move it to a **quarantine VLAN**, or hand the MAC a non-routable address — can be done remotely and stops nearly all spread, but it is **maximally disruptive** to the user and only works on the switch or access point you changed; a user who moves the device escapes it.
5. **A VLAN by itself filters nothing.** It only separates broadcast domains. Real separation needs an ACL or firewall between zones — and that is what makes segmentation the best **preemptive** containment against worms that tear through flat networks.
6. Other preemptive Layer 2 controls: a **separate "dirty" VLAN for each legacy device**, **private VLANs** so hosts on one switch can't talk to each other, **802.1X/NAC/MACsec** against rogue devices, **port security** against CAM-table flooding and MAC spoofing, and hardened **management, control and data planes**.
7. **Layer 3 containment** blocks by IP: block the **infected host's** traffic (short-term only — it may move or get a new lease), or block the **malicious destinations** (better, but only if your IP list is complete and stable), on network and host firewalls, router ACLs or a **null route**.
8. Each layer has a characteristic way of failing: physical needs someone on site, Layer 2 stays on one port, Layer 3 is beaten by changing IPs or a moving laptop, a host firewall on a compromised machine can be turned off. **Layer** your blocks and check what each one misses.

## Why this matters in a SOC { #why }

On the previous page the plan for a phishing case started with "EDR isolation" — one click, and the laptop is contained wherever it is. That's the right first move when you have an EDR agent. But a real network is full of things that **can't run one**: a ten-year-old PC driving a lab instrument, a building-management controller, a printer, a vendor appliance, an IP camera, a medical device, a contractor's laptop, a Raspberry Pi someone plugged in under a desk. When one of those turns hostile, the network is the only place you can stop it, and you need to know your options at each layer before the incident, not during it.

The layered view also helps you avoid two common mistakes. The first is reaching for the wrong layer: blocking an IP address (Layer 3) for malware that changes IPs every few minutes, when blocking the name (application layer) would hold. The second is reaching for **only one** layer: shutting a switch port and forgetting that the same malware has already beaconed from two other laptops that are now at home. This page and the next three go up the stack one layer at a time so you can pick deliberately.

## Checking every network layer { #layers }

An analogy: you want to stop one troublesome person in an office building. You can carry them out of the building (physical). You can lock the corridor door to their office (Layer 2 — the local neighbourhood). You can tell the mailroom to stop delivering anything to or from their street address (Layer 3 — addresses). You can lock one particular door, the one marked "4444", and leave the main entrance open (Layer 4 — ports). Or you can let them keep talking but intercept any conversation that mentions a particular topic (application — DNS names, URLs, mail senders). Each works, each has a different cost, and which is best depends on what they're doing.

Back to the network:

| Layer | The question to ask | Typical tools | Good for | Weak against |
| --- | --- | --- | --- | --- |
| Physical | Can we find the device and unplug it? | Someone on site, a cable | A device actively spreading; preserving evidence | Remote sites, cloud, unknown location |
| Link (2) | Can we disable the switch port or move it to an isolated VLAN? | Switch, wireless controller, NAC | Un-agentable devices (IoT, OT, legacy), worms | Devices that move; switches you don't control |
| Network (3) | Can we block the IP (or the device's IP)? | Network and host firewalls, router ACLs, null routes | Fixed C2 infrastructure, a whole bad range | Changing IPs, shared cloud/CDN IPs, roaming laptops |
| Transport (4) | Can we block a port or protocol? | Firewalls, router ACLs, host firewalls | Malware using an unusual port | Malware on 80/443 alongside real traffic |
| Application | Can we stop a protocol, or specific items inside it? | DNS policy, web proxy, mail gateway, IPS, WAF | Names, URLs, senders, file types | Encrypted or tunnelled traffic you can't inspect |

Use the table as a checklist during an incident: for each piece of attacker activity, ask "which layer is this on, and what do I control there?" The DNS, HTTP and SMTP pages earlier in this track described how those protocols work; the later pages of this section go into how to **disrupt** attacks that use them.

## Physical isolation { #physical }

Physically removing a device from the network — pulling the cable, turning off its Wi-Fi radio, unplugging the switch it hangs off — is the surest containment there is. No cable, no traffic, no spread. It is also usually the first step in collecting evidence for forensics. It has three conditions:

1. You, or someone you can phone, must be **physically next to** the device or its switch. Easy in a single office; hard for a branch three hours away; impossible for a cloud server.
2. Someone must be able to **find** it.
3. Everyone on the team must know the **procedure** and have the **access** to follow it — at 03:00 on a Sunday, not just during office hours.

Condition 2 is where most SOCs discover a gap. An alert gives you an IP address. Nobody can walk to an IP address.

### From IP address to a room — a worked trace { #find-device }

**Situation.** At 14:20 UTC, Saltbush Freight's network IDS reports `10.20.120.57` probing TCP 445 on every address in its subnet (network service discovery, **T1046**, the usual prelude to exploiting remote services over SMB, **T1210**). The asset inventory has nothing for that IP. Here is how the analyst gets from the IP to a physical place, step by step.

**Step 1 — IP → MAC and hostname, from DHCP.** The DHCP server recorded who it gave that address to. A Windows DHCP server writes a daily audit log; the line looks like this (most trailing fields removed):

```text
ID,Date,Time,Description,IP Address,Host Name,MAC Address
10,12/01/26,07:58:41,Assign,10.20.120.57,LAB-W7-03.corp.saltbush.example,00005E005314
```

Field by field: `ID 10` is the DHCP audit code for **"a new IP address was leased to a client"** (11 is a renewal, 12 a release); `Date`/`Time` say when, which matters because the address could have belonged to someone else yesterday; `IP Address` matches the alert; `Host Name` is what the client called itself — `LAB-W7-03`, which the analyst recognises as a lab test bench; `MAC Address` is the hardware address of its network card, `00-00-5E-00-53-14`. The MAC is the thread you follow into the switch. (The [DHCP page](../other-protocols/dhcp.md#ip-to-owner) covers this lookup in more detail.)

If there's no DHCP record (a static IP), the router or Layer 3 switch for that subnet still knows the MAC from its ARP table: `show ip arp 10.20.120.57`.

**Step 2 — MAC → switch port, from the MAC address table.** Every switch keeps a table (the **CAM table**, or MAC address table) of which MAC was last seen on which port, so it knows where to send frames. Ask the distribution switch for that subnet:

```text
DIST-B2# show mac address-table address 0000.5e00.5314
          Mac Address Table
-------------------------------------------
Vlan    Mac Address       Type        Ports
----    -----------       --------    -----
 120    0000.5e00.5314    DYNAMIC     Gi1/0/48
Total Mac Addresses for this criterion: 1
```

Line by line: `show mac address-table address ...` asks for one MAC only (Cisco writes MACs in dotted groups of four hex digits). `Vlan 120` is the VLAN it lives in. `DYNAMIC` means the switch learned it from traffic rather than having it configured. `Gi1/0/48` is the port — but on this switch port 48 is an **uplink** to another switch, not a desk. The device is further down the tree.

**Step 3 — follow the uplink.** Neighbour discovery (Cisco Discovery Protocol, or the vendor-neutral LLDP) tells you what's on the other end:

```text
DIST-B2# show cdp neighbors Gi1/0/48
Device ID        Local Intrfce   Holdtme   Capability  Platform   Port ID
ACC-B2-L1        Gig 1/0/48      152       S I         C9200L     Gig 1/0/52
```

`Device ID ACC-B2-L1` is the access switch on building 2, level 1; `Port ID Gig 1/0/52` is its uplink port. Log in there and repeat step 2:

```text
ACC-B2-L1# show mac address-table address 0000.5e00.5314
 120    0000.5e00.5314    DYNAMIC     Gi1/0/14
```

**Step 4 — port → jack → room, from the port description and the patch records.**

```text
ACC-B2-L1# show interfaces Gi1/0/14 description
Interface   Status   Protocol   Description
Gi1/0/14    up       up         B2-L1-J0414 Lab 1.12 bench 3
```

The description says the port is patched to wall jack `J0414` in lab room 1.12, bench 3. That only works because someone typed accurate descriptions when they patched the cable — which is exactly the kind of preparation that decides whether physical isolation takes five minutes or two hours.

**What the trace needs, in one list.** A mapping of DHCP scopes (or subnets) to buildings and floors; DHCP or NAC logs that tie an IP to a MAC at a given time; read access to switch MAC tables and neighbour tables; ports described with jack numbers, and jacks labelled on the wall; and a phone number for someone who can walk there. Write it as a runbook and test it before you need it.

### Don't switch it off { #dont-shutdown }

If you might do forensics on the device, **unplug the network and leave it running**. A great deal of evidence lives only in memory: running processes, network connections, injected code, decrypted malware, encryption keys, command history. Powering off destroys all of it.

For a laptop that has to be shipped somewhere for analysis, **hibernate** rather than shut down: hibernation writes the contents of RAM to disk (the hibernation file), which a memory-forensics tool can later read. A normal shutdown throws that away. **[Supplement]** Better still, if a remote memory-capture or EDR collection is possible over a quarantine path, capture memory **before** anything else happens to the machine — hibernation files are compressed and partial, and on encrypted disks you'll need the recovery key to read them.

### Air gaps are just very slow networks { #air-gap }

Physically separate ("air-gapped") networks make infection less likely, but not impossible. Data still crosses the gap: on USB drives, on maintenance laptops that visit both sides, in vendor updates, on backup media. Malware has repeatedly crossed air gaps this way (replication through removable media, **T1091**). A useful mental model is to treat an air gap as **a connection with very high latency** — days instead of milliseconds — and still apply the same controls you would to any connection: scan what crosses, log it, and limit who carries it.

## Containment at Layer 2 { #layer2 }

When you can't, or don't want to, physically disconnect a device, the next option is to cut it off at the switch. Assuming the attacker can't tamper with the switch itself, this is usually **as effective as pulling the cable** — and it can be done from anywhere by whoever can log in to the switch or the wireless controller. There are three common ways to do it.

### Option 1 — shut the port { #port-shutdown }

```text
ACC-B2-L1# configure terminal
ACC-B2-L1(config)# interface GigabitEthernet1/0/14
ACC-B2-L1(config-if)# description IR-4711 CONTAINED - SOC approval needed to re-enable
ACC-B2-L1(config-if)# shutdown
ACC-B2-L1(config-if)# end
```

Line by line: `configure terminal` enters configuration mode. `interface GigabitEthernet1/0/14` selects the port found in the trace. `description ...` replaces the jack label with a warning — the most important line for the next person, who will otherwise see a "broken" port and helpfully turn it back on (keep the jack number in your case notes). `shutdown` administratively disables the port: the link goes down and nothing passes. `end` leaves configuration mode.

What the switch shows afterwards:

```text
ACC-B2-L1# show interfaces status | include Gi1/0/14
Gi1/0/14  IR-4711 CONTAINED  disabled     120        auto   auto 10/100/1000BaseTX
```

`disabled` means administratively down — done on purpose. (A port that went down because of a fault shows `notconnect` or `err-disabled`.) Remember to save the configuration (`copy running-config startup-config`), or a switch reboot silently undoes the containment.

### Option 2 — move it to a quarantine VLAN { #quarantine-vlan }

Shutting the port stops the attacker, but it also stops **you**: you can't collect memory or files from a machine with no network. A quarantine VLAN is the middle ground — the device stays connected, but only to incident-response systems.

```text
ACC-B2-L1(config)# interface GigabitEthernet1/0/14
ACC-B2-L1(config-if)# description IR-4711 QUARANTINE VLAN 999
ACC-B2-L1(config-if)# switchport access vlan 999
ACC-B2-L1(config-if)# shutdown
ACC-B2-L1(config-if)# no shutdown
```

`switchport access vlan 999` moves the port from VLAN 120 to VLAN 999, the quarantine VLAN. `shutdown` followed by `no shutdown` bounces the link so the device notices, asks DHCP again and gets an address in the quarantine subnet instead of keeping its old one.

The VLAN is only half of it. **A VLAN separates; it doesn't filter.** What makes VLAN 999 a quarantine is the access list on its gateway:

```text
ip access-list extended QUARANTINE-IN
 remark --- DHCP so the host can get a quarantine address ---
 permit udp any eq 68 any eq 67
 remark --- EDR / forensic collector only ---
 permit tcp any host 10.50.0.20 eq 443
 remark --- sinkhole resolver that answers every name with a dead end ---
 permit udp any host 10.50.0.53 eq 53
 remark --- everything else is dropped and logged ---
 deny   ip any any log
!
interface Vlan999
 ip access-group QUARANTINE-IN in
```

Line by line: an **extended ACL** matches on source, destination, protocol and port, and is read top to bottom — the first matching line wins. The first `permit` lets DHCP requests (client port 68 to server port 67) through so the host gets an address. The second lets the host reach the forensic collector on HTTPS and nothing else on that server. The third lets it ask a sinkhole DNS server, so you can watch what names the malware tries to reach. `deny ip any any log` drops everything else **and logs it** — those log lines become a live list of what the malware is still trying to do. `ip access-group QUARANTINE-IN in` applies the list to traffic entering the VLAN's gateway interface from the quarantined hosts.

**[Caution]** Put only **one** device in the quarantine VLAN at a time, or use private-VLAN isolation inside it (below). Two infected machines in the same quarantine VLAN can still infect each other — the ACL only filters traffic that leaves the VLAN through the gateway.

### Option 3 — a non-routable DHCP reservation { #dhcp-reservation }

You can also create a DHCP reservation for the device's MAC that hands it an address which can't reach anything useful (for example from a range that no router will forward). This doesn't truly isolate the device — it can still talk to neighbours on the same VLAN, and an attacker with admin rights can simply set a static IP — but it disrupts much of the problem with nothing more than DHCP access. Treat it as a stop-gap while someone gets switch access.

### Strengths and weaknesses { #layer2-tradeoffs }

Layer 2 isolation is one of the most complete options there is: done remotely, effective in seconds, and with the device unable to talk to anything else, the chance of the damage spreading is minimal. Its costs are just as clear:

- It is **maximally disruptive**. The user, or the service running on the device, is completely out of action until the response finishes. For a user's PC that's a nuisance; for a server it may be an outage. (Sometimes that is exactly what you want.)
- It is **tied to one switch port or access point**. A user who finds the laptop "has no network" may carry it to another desk, a meeting room or the Wi-Fi, where your block doesn't exist, and expose the network all over again. This is one reason higher-layer blocks, or host-based ones, can be the better choice for mobile devices.
- It needs someone **empowered to change switch configuration** — which brings back the trust conversation from the previous page.

**[Supplement] NAC makes Layer 2 containment follow the device.** With 802.1X or a network access control (NAC) system, the switch asks a policy server which VLAN each device belongs in every time it connects. Mark the MAC or the device certificate as "quarantined" in NAC, and the device lands in VLAN 999 on **any** port or access point it joins. Most NAC systems can also push the change immediately to a device that's already connected, using RADIUS **change of authorisation (CoA)**. A NAC decision log might look like this:

```json
{"time":"2026-12-01T14:31:07Z","mac":"00-00-5E-00-53-14","switch":"ACC-B2-L1","port":"Gi1/0/14",
 "policy":"SOC-Quarantine","action":"CoA-Reauth","assigned_vlan":999,"case":"IR-4711"}
```

`policy` shows which rule matched, `action: CoA-Reauth` that the NAC server told the switch to re-authenticate the port immediately, and `assigned_vlan: 999` where the device ended up. If the user now moves the laptop to Wi-Fi, the same policy applies there.

## Preemptive containment at Layer 2 { #preemptive-l2 }

Detecting and stopping an attack matters, but it is better to design the network so the attack can't spread in the first place. These are the standard Layer 2 design practices that make lateral movement hard, keep rogue devices off the network and limit physical-access attacks.

### Network segmentation — and why a VLAN isn't a wall { #segmentation }

Flat networks fail catastrophically. In 2017, WannaCry and NotPetya spread across entire organisations in hours by exploiting SMB on every reachable machine (**T1210**) and copying themselves from host to host (**T1570**). Where there was nothing between a laptop and the server farm, the whole estate fell; where there were filtered zones, damage stopped at the boundaries.

Segmentation means dividing the network into zones by need — user workstations, servers, management, OT, guests, legacy — and placing **filtering** between them. The word that trips people up is "filtering":

- A **VLAN** splits one switch into several separate broadcast domains, and each VLAN becomes its own IP subnet. That's all it does.
- Traffic between VLANs still flows freely through the router or Layer 3 switch that connects them — **unless** an ACL or firewall at that point says otherwise.

So "we have VLANs" does not mean "we are segmented". The test is: can a workstation reach TCP 445 on a server in another VLAN? If nothing says no, the VLANs are labels, not walls. Even on a tiny network with a handful of devices, if there are both clients and servers, split them and filter the traffic between the two zones. Modern attack techniques mean traffic on the LAN should never be assumed trustworthy.

### One "dirty" VLAN per legacy device { #dirty-vlan }

Some devices can't be patched or protected: the Windows 7 lab PC, an old controller, a device whose vendor went bust. Assume they're more likely to be compromised and used as a foothold or command-and-control relay, and apply least privilege hard. Put each one on **its own** "dirty" VLAN — one per device, not one shared dirty VLAN, or the dirty devices just infect each other — with filtering that allows only the specific flows it needs (for example, the lab PC may talk to one file server on one port) and nothing else.

### Private VLANs — isolating neighbours on the same switch { #pvlan }

Segmentation stops one zone taking down another. It doesn't stop devices **inside** the same zone attacking each other. A **private VLAN (PVLAN)** does: ports are set as **isolated** hosts, which can only talk to a **promiscuous** port (the gateway), never to each other.

```text
vlan 201
 private-vlan isolated
vlan 200
 private-vlan primary
 private-vlan association 201
!
interface GigabitEthernet1/0/10
 switchport mode private-vlan host
 switchport private-vlan host-association 200 201
!
interface GigabitEthernet1/0/48
 switchport mode private-vlan promiscuous
 switchport private-vlan mapping 200 201
```

Line by line: VLAN 201 is created as an **isolated** secondary VLAN; VLAN 200 is the **primary** VLAN and is associated with 201. Desk port `Gi1/0/10` is a PVLAN **host** port in primary 200 / isolated 201 — it can reach only promiscuous ports. Uplink `Gi1/0/48` is the **promiscuous** port mapped to both, so every host can still reach the gateway. The result: a worm released on one PC in this VLAN can't reach the PC on the next desk at Layer 2. (Exact syntax and prerequisites differ between platforms; many wireless systems offer the same idea as "client isolation".)

### Keeping rogue devices off — 802.1X, NAC, MACsec { #rogue-devices }

Switch security features stop a whole class of physical attacks before they cause trouble: an attacker plugging a cellular-connected Raspberry Pi into a meeting-room jack as a remote-access drop box (hardware additions, **T1200**), or a user plugging in their own wireless access point.

- **Port-to-MAC locking** pins a port to known MAC addresses — simple, but MACs can be spoofed.
- **802.1X** makes a device prove its identity (ideally with a certificate) before the port passes any traffic.
- **NAC** adds policy on top: who and what is allowed, which VLAN they get, and quarantine as shown above.
- **MACsec (802.1AE)** encrypts and authenticates each frame on the link, so a device spliced in between a PC and the wall can't read or inject traffic.

### Port security against CAM flooding and MAC spoofing { #port-security }

The CAM table has a fixed size. In a **CAM-table overflow** attack, a tool sends thousands of frames from made-up MAC addresses until the table is full. A switch that can't learn new MACs floods unknown traffic out of every port — behaving like an old hub — and the attacker can now see traffic meant for others. MAC spoofing (claiming another device's MAC) and ARP cache poisoning (**T1557.002**) are related ways of getting into the middle of a conversation. **Port security** caps how many MACs a port may learn:

```text
interface GigabitEthernet1/0/14
 switchport mode access
 switchport port-security
 switchport port-security maximum 2
 switchport port-security mac-address sticky
 switchport port-security violation shutdown
```

`switchport mode access` makes it a plain access port (port security needs that). `switchport port-security` turns the feature on. `maximum 2` allows two MACs — for example a desk phone and the PC behind it. `mac-address sticky` remembers the first MACs learned and writes them into the configuration. `violation shutdown` (the default) puts the port into `err-disabled` when a third MAC appears, which stops a flood dead and generates a log line. The other modes are `restrict` (drop and log the extra MACs, keep the port up) and `protect` (drop silently — avoid it, because you lose the signal).

A violation shows up in the switch log like this, and is worth forwarding to the SIEM:

```text
%PORT_SECURITY-2-PSECURE_VIOLATION: Security violation occurred, caused by MAC address 0000.5e00.53a7 on port GigabitEthernet1/0/14.
```

### The three traffic planes { #planes }

Every network device carries three kinds ("planes") of traffic, and each needs auditing so that only current, authenticated protocols are used and unneeded services are switched off:

| Plane | What it carries | Switch examples | Router examples | Harden by |
| --- | --- | --- | --- | --- |
| Management | Traffic used to administer the device | SSH, SNMP, web UI | SSH, SNMP, API | SSHv2 only (no Telnet), SNMPv3 not community strings, admin access only from a management network, strong unique passwords and MFA via central AAA |
| Control | Traffic that decides where data goes | CDP/LLDP, Spanning Tree (STP) | OSPF, EIGRP, BGP | Disable CDP/LLDP on user ports, BPDU guard against rogue switches, routing-protocol authentication |
| Data | The users' traffic itself | Frames | Packets | ACLs, segmentation, port security, PVLANs |

Why it matters for containment: if an attacker owns the **management plane** of a switch, every Layer 2 block on this page can be undone by them. The containment tools are only as trustworthy as the devices they run on.

## Layer 3 containment { #layer3 }

At Layer 3 you block by **IP address**. There are two very different targets: the **infected internal device** (isolate it) or the **malicious external destination** (stop everyone from reaching it). Several tools can do either.

### Firewall blocks — the device or the destination { #firewall-l3 }

Firewalls are the obvious tool; blocking traffic by IP is what they're built for. A generic rule set for the incident looks like this:

```text
# rule  action  source              destination          log  expires     comment
  10    deny    10.20.120.57/32     any                  yes  2026-12-08  IR-4711 infected host (short-term)
  11    deny    any                 198.51.100.23/32     yes  2027-03-01  IR-4711 C2 server
  12    deny    any                 203.0.113.0/26       yes  2027-03-01  IR-4711 C2 hosting range
```

Rule 10 blocks **everything from the infected host** to anywhere outside — effectively cutting it off from the internet. But it is keyed on an IP address that DHCP may hand to a different device tomorrow, and the device may move to another subnet; use it for hours, not weeks, and give it an expiry date. Rules 11 and 12 block **the destination** for every device behind the firewall. That doesn't depend on where the infected device is, which is better — but it relies on you knowing the **complete** set of IPs. Malware that reaches its server through a domain name whose IPs keep changing (fast flux, **T1568.001**) slips past an IP block within minutes; for that, a DNS-based block (a later page) is the right tool. The `log` column matters: every hit on rules 11 and 12 is a host still trying to reach the C2 — a free list of other infected machines.

### Host firewall versus network firewall { #host-vs-network-fw }

Both kinds of firewall can carry these blocks, and in most incidents you'll want both.

| | Network firewall | Host firewall |
| --- | --- | --- |
| Scope | Everything behind it, with one central change | One device, surgically |
| Follows a roaming laptop | Only if the laptop is forced to VPN back home | Yes — the block travels with the device |
| Trust on a compromised host | Not affected | **Short-term only**: an attacker with admin rights can disable or revert it (**T1562.004**) |
| Getting permission | Harder — an organisation-wide change | Usually easier — one machine |

The key line is the third. A device under attacker control can't be trusted to enforce its own safeguards for long, so a host-firewall block on the victim is a quick tactical measure, not a lasting one. A PowerShell example of a Layer 3 host block (the next page explains the cmdlet in depth):

```powershell
New-NetFirewallRule -DisplayName "IR-4711 block C2" -Direction Outbound -RemoteAddress 198.51.100.23 -Action Block
```

On Windows, adding that rule logs **event 4946** ("a rule was added to the Windows Firewall exception list") when rule-level policy change auditing is on; an attacker deleting it logs **4948**. Watching for a 4948 on a contained host tells you someone is fighting your containment. ([Host firewall events](../important-events/firewall-object-access.md#firewall-changes) has the details.)

### Router ACLs { #router-acl }

Routers can drop traffic by IP with access lists, acting as simple firewalls:

```text
ip access-list extended IR-4711-BLOCK
 deny   ip any host 198.51.100.23 log
 deny   ip any 203.0.113.0 0.0.0.63 log
 permit ip any any
!
interface GigabitEthernet0/0/1
 ip access-group IR-4711-BLOCK out
```

The two `deny` lines drop traffic to the C2 host and the /26 range (`0.0.0.63` is a **wildcard mask** — the inverse of the subnet mask 255.255.255.192). The last line, `permit ip any any`, is the one people forget: every ACL ends with an invisible "deny everything", so leaving it out turns a two-address block into **a full outage** on that interface. That's exactly why router changes are more error-prone than firewall changes, and why most organisations want them made by the people who run the routers.

### Null routes — blackholing { #null-route }

A **null route** (blackhole route) tells a router to send traffic for a destination to `Null0`, a virtual interface that throws everything away — the `/dev/null` of a router.

```text
CORE-R1(config)# ip route 198.51.100.23 255.255.255.255 Null0 name IR-4711-C2
CORE-R1# show ip route 198.51.100.23
Routing entry for 198.51.100.23/32
  Known via "static", distance 1, metric 0 (connected)
  Routing Descriptor Blocks:
  * directly connected, via Null0
```

`ip route` adds a static route; `198.51.100.23 255.255.255.255` is a single host (/32); `Null0` is the bin; `name` documents why. The `show` output confirms that the router now believes the best path to the C2 is "the bin".

- **Destination blackholing** (above) drops traffic **to** a place.
- **Source blackholing** drops traffic **from** a place. A plain route can't do that by itself, because routers forward by destination; it is done by combining a null route with unicast reverse-path forwarding (uRPF), which drops packets whose source address routes to `Null0`.

**[Supplement]** At internet scale this is called **remotely triggered blackholing (RTBH)**: a route to the bad address is tagged and announced by BGP to all your edge routers at once (and, for DDoS, to your provider using the well-known `BLACKHOLE` community defined in RFC 7999). It's powerful and blunt; in a typical enterprise SOC, firewall-based blocks are the safer everyday choice, and blackholing is something you ask the network team for.

DNS-based blocking — answering queries for a bad name with a dead end — is the other common way to disrupt traffic at Layer 3, and gets its own page later in this section.

## A worked incident — the device that can't run an agent { #worked-example }

Back to IR-4711 at Saltbush Freight. Combining the trace with the IDS and firewall data, the analyst knows:

- `LAB-W7-03` (`10.20.120.57`) is a Windows 7 PC driving a lab instrument. It **can't run the EDR agent**, so one-click isolation isn't available.
- Since 14:05 it has been scanning TCP 445 across VLAN 120 (**T1046**) and has tried to exploit SMB on three hosts (**T1210**).
- It beacons over HTTPS to `198.51.100.23` and, when that fails, to addresses in `203.0.113.0/26` (**T1071.001**).
- VLAN 120 also holds 40 user workstations. VLAN 120 has no ACL toward the server VLAN.

The analyst goes up the stack:

| Time (UTC) | Layer | Action | Why this layer |
| --- | --- | --- | --- |
| 14:27 | 2 | Move `Gi1/0/14` on `ACC-B2-L1` to quarantine VLAN 999, bounce the port, set the description | Stops the SMB scanning **now**; the device has no agent and isn't mobile, so Layer 2 is clean. Quarantine rather than shutdown, so the forensic collector can still reach it |
| 14:28 | 2 | Phone the lab manager: leave the PC running, don't unplug or reboot it | Preserve memory for forensics |
| 14:30 | 3 | Firewall rules 11 and 12: deny any → `198.51.100.23` and `203.0.113.0/26`, logged | Protects every other device if the same malware is elsewhere; the logs will show it |
| 14:32 | — | Historical check: which hosts reached those IPs in the last 30 days? | Scope. Result: one other host, `WS-0221`, contacted `198.51.100.23` twice yesterday |
| 14:35 | Host | EDR isolation of `WS-0221` (it **does** run the agent) | Host-based action for a device that may move |
| 14:40 | 3 | Temporary ACL between VLAN 120 and the server VLAN: deny TCP 445/139 from workstations except to the two file servers | Limits SMB worm spread while the scope is still uncertain |
| next week | 2 | Permanent: `LAB-W7-03` (after rebuild) gets its own dirty VLAN allowing only its one file-server flow; port security on lab ports | Preemptive containment so the next incident doesn't happen |

Notice how many layers one small incident used, and how each choice followed from a fact: no agent → Layer 2; fixed C2 IPs → Layer 3 destination block; a second host with an agent → host-based isolation; a flat VLAN → a temporary segmentation ACL. The quarantine-VLAN ACL's `deny ... log` lines and the firewall's rule-11/12 hits then become the monitoring for the rest of the case.

## The 2026 view { #trends }

!!! success "[2026 Current] Still valid"
    Thinking layer by layer, the IP → MAC → port → jack trace, "don't shut it down", quarantine VLANs with a real ACL, the warning that a VLAN alone filters nothing, segmentation against worms, one dirty VLAN per legacy device, PVLANs, 802.1X/NAC, port security, plane hardening, and the trade-offs between device blocks and destination blocks at Layer 3 — all of it still holds. The unmanaged and un-agentable device problem (IoT, OT, medical, legacy) is, if anything, larger than it was, which keeps network-layer containment essential.

!!! info "[Changed] What has changed"
    - **EDR has taken over the "first click" for managed hosts.** EDR isolation behaves like a Layer 2 quarantine that follows the device anywhere, leaving only the EDR's own channel open. Some platforms go further and turn **every managed host's firewall into a containment tool** for devices that have no agent: Microsoft Defender's "contain device" and its 2025 "contain IP" policy, for example, tell onboarded machines to refuse traffic to and from a suspicious unmanaged device or IP — Layer 3 containment enforced at hundreds of endpoints at once.
    - **NAC and change-of-authorisation are routine.** Quarantine is increasingly a SOAR action that calls the NAC system and moves the device on whatever port or access point it is using, rather than a manual switch change.
    - **Microsegmentation is now mainstream guidance.** CISA published part one of its zero trust microsegmentation guidance in July 2025, describing segmentation down to individual workloads and identities as foundational. Host-based and software-defined segmentation tools let you write "this lab PC may only reach that file server on 445" without re-cabling.
    - **MAC randomisation.** Phones, tablets and laptops increasingly use random or per-network "private" MAC addresses on Wi-Fi, so tracing by MAC across days or networks is less reliable on guest and BYOD Wi-Fi. Corporate networks usually use managed device identity (802.1X certificates) instead.
    - **More of the network is in the cloud.** There the Layer 3/4 containment tools are security groups, network security groups and network ACLs, and the "switch port" equivalent is moving a workload to an isolation security group.
    - Newer Microsoft documentation often calls the built-in host firewall simply "Windows Firewall" rather than "Windows Defender Firewall"; whatever the name, the PowerShell cmdlets are unchanged.

!!! warning "[Caution] What is wrong or risky to do the old way"
    - **Don't call VLANs segmentation** unless an ACL or firewall filters between them. Test it: try to reach a server port from a workstation.
    - **Don't put several infected devices in one shared quarantine VLAN** without client isolation — they can infect each other.
    - **Don't forget the invisible "deny all"** at the end of a router ACL; one missing `permit ip any any` is an outage. Ask the network team to make router changes.
    - **Don't trust a host firewall on a compromised machine** for more than a short tactical block. Watch for 4948 (rule deleted) and 4950 (firewall setting changed) on contained hosts.
    - **Don't block only IPv4.** If the network runs IPv6 (and most modern operating systems prefer it when available), an IPv4-only block or a quarantine ACL without an IPv6 equivalent leaves a path open. Check both address families.
    - **Cloud security-group swaps may not cut existing connections.** On some platforms, connections already being tracked can survive a security-group change for a while; for an immediate cut, also use a stateless network ACL, or stop the workload after capturing what you need.
    - **Don't power off for convenience** when forensics may be needed — unplug or isolate, and capture memory first.

## Practice questions { #quiz }

### Question 1

An alert says `10.30.8.112` is spreading malware by SMB. The asset inventory has no entry for it, and it's a printer-like device that can't run an agent. Describe how you would find it physically and which Layer 2 containment option you'd choose, and why.

??? success "Answer and explanation"
    **Find it:** look up `10.30.8.112` in the DHCP log (or, if it's static, the gateway's ARP table) to get its **MAC address** and hostname, checking the lease time matches the alert time. Search the distribution switch's **MAC address table** for that MAC; if it appears on an uplink, use **CDP/LLDP** to find the next switch and repeat until you reach an access port. Read the port **description** to get the jack and room, and confirm on the patch records. **Contain it:** because it can't run an agent and is actively spreading, Layer 2 is the right layer. A **quarantine VLAN** with an ACL that allows only the forensic collector (and DHCP/sinkhole DNS) is usually best: spread stops, but you can still collect evidence, and the ACL's deny-and-log lines show what it keeps trying. If you have no quarantine VLAN, **shut the port** and set a clear description so nobody re-enables it. Save the configuration. Since it's a fixed device, the "user carries it elsewhere" weakness matters less — but NAC quarantine would close that gap anyway. Then check for other hosts it has already reached.

### Question 2

A colleague says: "We're already segmented — servers are in VLAN 10 and workstations in VLAN 20." During an incident you see a workstation in VLAN 20 connecting to TCP 445 on a server in VLAN 10. What's wrong with the colleague's claim, and what would actually segment them?

??? success "Answer and explanation"
    **A VLAN only separates broadcast domains and makes separate IP subnets; it doesn't filter.** Traffic between VLAN 10 and VLAN 20 is routed by the Layer 3 switch or router that connects them, and unless there's an **ACL or firewall** at that point, everything passes — which is exactly what the 445 connection shows. To segment, put filtering between the zones: allow only the flows workstations need (for example, 445 to the two file servers, 443 to the application servers), deny the rest and log the denies. For legacy or high-risk devices, give each its own dirty VLAN with tight rules; within a zone, consider PVLANs or host-based microsegmentation so peers can't attack each other. This is the preemptive containment that stops a WannaCry-style worm at the zone boundary.

### Question 3

Malware on several laptops beacons to `c2.ledger-sync.example`. Over the last hour that name has resolved to 14 different IPs. Your manager asks you to "just block the IPs on the firewall and null-route them on the core router." Evaluate this plan.

??? success "Answer and explanation"
    The IP-based plan is **weak for this attack**. A name that keeps resolving to new IPs (fast flux, T1568.001) will reach a fifteenth IP within minutes, so a Layer 3 destination block is a race you lose; shared hosting IPs may also carry legitimate sites. Null-routing on the core router adds risk (router changes are error-prone and usually belong to the network team) without fixing the underlying problem. And firewall blocks don't protect laptops that leave the office. Better: block the **name** with a DNS policy (and the proxy), because the name is the stable part; **isolate the infected laptops with EDR** (host-based, follows them home); hunt for other hosts that resolved the name; and keep the IP blocks only as a short-term supplementary layer with expiries, using their logged hits to spot additional victims. Choose the layer where the attacker's infrastructure is **stable**.

## Related { #related }

- [Containment and the Trust to Act](containment-trust.md) — choosing and layering blocks; why analysts need the power to act
- [DHCP](../other-protocols/dhcp.md) — tying an IP address to a MAC, a hostname and an owner
- [Host firewalls](../endpoint-defense/vbs-firewall-antivirus.md#host-firewalls) — profiles, default-deny and firewall logs
- [Firewall and object-access events](../important-events/firewall-object-access.md) — 4946/4948 and Windows Filtering Platform events
- [Lateral movement, collection and exfiltration](../endpoint-attacks/lateral-collection-exfil.md) — what segmentation is trying to stop
- [Choosing a response](../intrusion-response/choosing-response.md) — when to contain and when to watch first
