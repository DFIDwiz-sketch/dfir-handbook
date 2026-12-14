---
title: "5.6 — Meddler-in-the-middle attacks and their traces: ARP spoofing, port stealing, the first UDP reply"
tags:
  - training
  - network-forensics
  - mitm
  - arp
  - dns
---

# 5.6 — Meddler-in-the-middle attacks and their traces: ARP spoofing, port stealing, the first UDP reply { #mitm }

!!! abstract "What this lesson covers"
    - What a meddler-in-the-middle (MITM) is, and why **both attackers and investigators** use the technique
    - **ARP spoofing**: how it works, the traces it leaves in pcaps, on endpoints and on switches, and how to stop it
    - **Port stealing and MAC flooding**: attacks that unsettle a switch's MAC address table, and what gets logged
    - **"With UDP, the first reply wins"**: traces of forged DNS answers and rogue DHCP servers
    - Three common principles, and other LAN attacks (STP, ICMP Redirect, IPv6 RA, abuse of name-resolution protocols)
    - Knowing the attack tools (Bettercap, Ettercap, dsniff, Yersinia) **from an investigator's point of view**

!!! note "About the example output in this lesson"
    For this lesson I didn't generate or run any attack traffic. The **(Illustrative output)** blocks below are **examples I constructed** to show what the tools would display. Please read them as distinct from **(Lab output)**, which comes from actually running something. Field names (`arp.duplicate-address-detected` and so on) were checked against tshark 4.2.2's field list (`tshark -G fields`). The case is **(hypothetical)**, and names and addresses are made up.

## 1. The situation: login details have leaked { #situation }

**(Hypothetical)** An HR staff member's PC, `10.10.6.31`, was used to log in to the internal HR system (`http://hr.corp.example`, old-style HTTP Basic authentication). A few hours later that account was used from somewhere unfamiliar. No malware turned up on the PC. The staff member says, "The internet dropped out a few times that morning."

The manager suspects **someone may have slipped into the same office LAN**. This lesson sets out **what traces** meddler-in-the-middle attacks like this **leave, and where**.

## 2. What a meddler-in-the-middle is { #what-is-mitm }

A meddler-in-the-middle **quietly inserts itself** into the path between two systems to watch, alter or block their traffic.

**Analogy: swapping the letterbox labels.** If you secretly swap the unit numbers on a block of flats' letterboxes, mail for unit 302 lands in your box. Open it, reseal it and pop it in 302's box, and 302 is none the wiser.

**Where the analogy falls short.** On a network, the "unit number labels" (the address mapping tables) aren't visible to anyone and get re-applied automatically every few seconds or minutes. So the attacker has to keep swapping them **over and over**, and that repetition is what leaves the trace.

MITM is **a technique both sides use**.

| Who | Examples | How |
| --- | --- | --- |
| Attackers | Stealing accounts, tampering with traffic, steering users to fake sites | Forged ARP, DNS and DHCP; manipulating switches |
| Investigators and defenders | Proxy logs, intrusion detection, data loss prevention, watching an infected PC's traffic | NAT rules, web proxies, network taps, TLS inspection devices |

On the investigation side, you can stand in the middle with nothing more than a NAT rule that diverts traffic for an attacker's server to an analysis box, or by switching on a proxy. Attackers have to change the environment **covertly**, and that leaves traces. **TLS interception**, which gets into encrypted traffic, is covered in Lesson 5.7. Here we focus on the step before that: **how traffic gets pulled towards the meddler**.

## 3. ARP spoofing { #arp-spoofing }

### 3.1 ARP revisited { #arp-basics }

To send a frame within a LAN, you need the other side's **MAC address**. A PC that only knows the IP address asks:

1. **ARP request** (broadcast): "Whoever has `10.10.6.1`, what's your MAC address?"
2. **ARP reply** (unicast): "`10.10.6.1` is at `00:1c:42:fe:00:01`."
3. The PC keeps that pair in its **ARP cache** for a while and uses it without asking again.

ARP **has no authentication and no state.** There's no way to check a reply is genuine, and many systems will overwrite an existing cache entry from **an unsolicited reply** or a **gratuitous ARP** (a host announcing its own address). Exactly what's accepted varies by operating system and configuration (Linux, for instance, uses the `arp_accept` setting to decide whether to create new entries). But a reply saying "the MAC for an address you already know has changed" is usually accepted.

### 3.2 How the attack works { #arp-attack }

An attacker on the LAN keeps sending **forged ARP replies**:

- To the victim PC: "The gateway `10.10.6.1` is at **my MAC**."
- To the gateway: "PC `10.10.6.31` is at **my MAC**."

Frames from both sides now come to the attacker. If the attacker passes each packet on to its real destination (routing it), everything keeps working and the victim is unlikely to notice. Meanwhile the attacker can read plaintext credentials, alter content or block particular traffic. Targeting the gateway is most common, but it can be done between any two PCs.

### 3.3 Traces in a pcap { #arp-pcap }

With a capture mirrored from the victim PC's switch port, look for the following.

**① Two MACs for the same IP.** When Wireshark sees an ARP claiming a different MAC for an IP–MAC pair it has already seen, it raises "Duplicate IP address configured" in Expert Info and appends `duplicate use of ... detected!` to the Info column. The filter is `arp.duplicate-address-detected`, and the frame where it saw the earlier pairing is `arp.duplicate-address-frame`.

**(Illustrative output)**

```text
$ tshark -r pc31-mirror.pcap -Y 'arp.opcode==2' -T fields -e frame.number -e frame.time -e eth.src -e arp.src.proto_ipv4 -e arp.src.hw_mac -e arp.dst.proto_ipv4
112   2026-12-09 09:41:02.118   00:1c:42:fe:00:01   10.10.6.1    00:1c:42:fe:00:01   10.10.6.31
2051  2026-12-09 10:12:40.004   00:1c:42:0a:06:42   10.10.6.1    00:1c:42:0a:06:42   10.10.6.31
2063  2026-12-09 10:12:42.006   00:1c:42:0a:06:42   10.10.6.1    00:1c:42:0a:06:42   10.10.6.31
2079  2026-12-09 10:12:44.009   00:1c:42:0a:06:42   10.10.6.1    00:1c:42:0a:06:42   10.10.6.31
...
$ tshark -r pc31-mirror.pcap -Y 'arp.duplicate-address-detected' | head -2
 2051 ... 00:1c:42:0a:06:42 → 00:1c:42:0a:06:1f ARP 42 10.10.6.1 is at 00:1c:42:0a:06:42 (duplicate use of 10.10.6.1 detected!)
 2063 ... 00:1c:42:0a:06:42 → 00:1c:42:0a:06:1f ARP 42 10.10.6.1 is at 00:1c:42:0a:06:42 (duplicate use of 10.10.6.1 detected!)
```

In this example, the normal reply at 09:41 gave the gateway's MAC (`...fe:00:01`), but from 10:12:40 a different MAC (`...0a:06:42`) claims the same IP.

**② Replies arriving unprompted at a steady interval.** A normal ARP reply comes once, straight after a request. Replies repeating **every two seconds with no request**, as above, are an attempt to keep overwriting the cache. The interval depends on the tool and its settings.

**③ Frames after the gateway MAC changes.** After 10:12:40, frames the PC sends off the LAN have a destination MAC (`eth.dst`) of the attacker, not the gateway.

**④ TTL drops by one more.** Packets from outside now pass through the attacker as well, so packets from the same server arrive with a TTL **one lower** than before the attack (63 → 62, for example). The trace remains unless the attacker tampers with the TTL.

**⑤ ICMP Redirect.** If the attacker's machine passes packets on using an ordinary operating system's routing, the OS may send the victim PC an **ICMP Redirect** saying "you'd be better off going straight to the gateway". It's left behind unless the tool or the attacker switched this off.

**⑥ The ARP that puts things back.** Many tools re-announce the real MAC when they exit, restoring the victim's cache. The time of these "restore" replies is a clue to **when the attack ended**. They're replies sent from the attacker's MAC whose content is the correct MAC.

**(Illustrative output)**

```text
$ tshark -r pc31-mirror.pcap -Y 'ip.src==10.10.1.80' -T fields -e frame.time -e eth.src -e ip.ttl | awk 'NR%40==1'
2026-12-09 09:55:10.402   00:1c:42:fe:00:01   63
2026-12-09 10:13:05.117   00:1c:42:0a:06:42   62
2026-12-09 10:20:41.880   00:1c:42:0a:06:42   62
2026-12-09 10:31:58.006   00:1c:42:fe:00:01   63
$ tshark -r pc31-mirror.pcap -Y 'icmp.type==5' -T fields -e frame.time -e ip.src -e icmp.redir_gw
2026-12-09 10:13:05.118   10.10.6.66   10.10.6.1
```

Between 10:13 and 10:20, replies from the HR system (`10.10.1.80`) arrive from the attacker's MAC with a TTL of 62. By 10:31 things are back to normal. The attacker's IP (`10.10.6.66`) gave itself away as the sender of the ICMP Redirect.

!!! tip "There are false positives"
    "Two MACs for one IP" also happens during **failover of redundant equipment** (VRRP, HSRP), virtual machine migration, a laptop switching between wired and wireless, and duplicate IP configuration. A single change that then settles is most likely failover. **Constant repetition at a short interval**, together with **other traces such as TTL changes and Redirects**, tips the balance towards an attack.

### 3.4 Traces on endpoints and switches { #arp-other-sources }

Even without a pcap, there are places to check.

- **The PC's ARP cache**: be suspicious if the gateway IP maps to the attacker's MAC, or if **two different IPs point to the same MAC**. The cache is volatile and disappears within minutes, so grab it early in the response.

**(Illustrative output)**

```text
PS C:\> Get-NetNeighbor -AddressFamily IPv4 -InterfaceAlias Ethernet | ? State -ne Unreachable | ft IPAddress,LinkLayerAddress,State
IPAddress     LinkLayerAddress   State
---------     ----------------   -----
10.10.6.1     00-1C-42-0A-06-42  Reachable
10.10.6.66    00-1C-42-0A-06-42  Stale
10.10.6.20    00-1C-42-0A-06-14  Stale
```

The gateway (`10.10.6.1`) and `10.10.6.66` share a MAC. On Linux use `ip neigh`; on macOS, `arp -an`.

- **Switch logs**: with **DHCP snooping plus Dynamic ARP Inspection (DAI)** switched on, the switch drops ARP that doesn't match its DHCP records and logs it. Formats vary by vendor; the line below is just an example of the shape.

**(Illustrative output)**

```text
Dec  9 10:12:40 sw-3f-01 %SW_DAI-4-DHCP_SNOOPING_DENY: 1 Invalid ARPs (Res) on Gi1/0/12, vlan 10.([001c.420a.0642/10.10.6.1/001c.420a.061f/10.10.6.31/10:12:40 KST Wed Dec 9 2026])
```

- **Monitoring tools such as arpwatch**: they remember IP–MAC pairs and raise alerts like "changed ethernet address" when one changes, or "flip flop" when it switches back and forth.
- **Zeek**: the default logs have no ARP records. To see ARP, you need the pcap or another tool.

### 3.5 Stopping it { #arp-defence }

| Measure | What it does | Limits |
| --- | --- | --- |
| DHCP snooping + Dynamic ARP Inspection (DAI) | The switch drops ARP that doesn't match the IP–MAC pairs it handed out via DHCP | Devices with static IPs have to be registered separately |
| Static ARP entries | Pin the gateway MAC on important PCs | High admin overhead, so keep it to high-risk assets or a segment under attack |
| Port security, 802.1X | Stop just any device joining the LAN | Doesn't stop an insider or an infected PC already on it |
| Encryption | HTTPS, SMB signing and encryption, etc. | Even if traffic is diverted, the content and credentials stay protected. The most fundamental fix |

The direct cause in this case is **plaintext HTTP Basic authentication**. As well as stopping people getting in the middle, it matters that there's nothing to see if they do.

## 4. Port stealing and MAC flooding { #port-stealing }

### 4.1 The switch's MAC address table { #cam }

A switch looks at the **source MAC** of each frame coming into a port and notes "this MAC lives on this port" in a table (the CAM table, or MAC address table). Later frames for that MAC go out of that port only.

### 4.2 Port stealing { #port-stealing-how }

If an attacker keeps sending frames **with the victim's MAC as the source** from their own port, the switch updates its table to say "the victim has moved to this port". Frames meant for the victim then go to the attacker's port. When the victim sends another frame, the table flips back, so the entry **bounces between two ports**.

- **Symptoms for the victim**: the connection **drops out and comes back**. In this case, "the internet dropped out a few times" could fit this attack, or frames being passed on late during the ARP spoofing in section 3.
- **Switch logs**: many switches log "this MAC is moving between ports" (MAC flapping).

**(Illustrative output)**

```text
Dec  9 10:05:17 sw-3f-01 %SW_MATM-4-MACFLAP_NOTIF: Host 001c.420a.061f in vlan 10 is flapping between port Gi1/0/5 and port Gi1/0/12
```

If `Gi1/0/5` is the victim PC's usual port, the next question is what's plugged into `Gi1/0/12` (cabling register, the switch's MAC table, LLDP/CDP neighbour details).

### 4.3 MAC flooding { #mac-flooding }

Another approach is to send huge numbers of frames with random source MACs to **fill the MAC address table**. A switch with a full table may send frames for unknown destinations out of every port (flooding), behaving like a hub, so the attacker can see other people's traffic. In a pcap, it looks like **thousands to tens of thousands of never-before-seen MACs** in a short time. Switches may also log a warning that the table is full.

### 4.4 Stopping it { #port-security }

**Port security** limits how many MACs each port allows, or pins the port to the first MAC it sees. On a violation it shuts the port and logs it. Most enterprise switches have this, so the attack works better on smaller, less well-managed networks.

**(Illustrative output)**

```text
Dec  9 10:05:18 sw-3f-01 %PORT_SECURITY-2-PSECURE_VIOLATION: Security violation occurred, caused by MAC address 001c.420a.061f on port GigabitEthernet1/0/12.
```

## 5. With UDP, the first reply wins { #udp-first-response }

### 5.1 Why UDP is the problem { #why-udp }

TCP uses the three-way handshake and sequence numbers to check that "this reply belongs to my connection". UDP has nothing like that, so applications often accept **the first reply whose addresses and ports match**. Checking the reply is genuine is left to the application. DNS, DHCP and others share this property.

### 5.2 Forged DNS answers { #dns-spoofing }

1. The PC asks its DNS server for `hr.corp.example`.
2. An attacker on the same LAN who can see the query (for instance, one sitting in the middle as in section 3) sends a fake answer matching the query's **transaction ID and port**. Being closer, it arrives first.
3. The PC uses the first, fake answer and discards the real one that turns up later.

**Traces in a pcap**: **two answers to the same query (same ID)**, with different contents, and **usually the first one looks off** (its TTL and IP ID patterns don't match the server's usual replies, or its format differs).

**(Illustrative output)**

```text
$ tshark -r pc31-mirror.pcap -Y 'dns.flags.response==1 && dns.qry.name=="hr.corp.example"' -T fields -e frame.number -e frame.time -e ip.src -e ip.ttl -e dns.id -e dns.a -e dns.resp.ttl -e dns.retransmit_response
2210  2026-12-09 10:14:11.402551  10.10.1.53  64  0x5c1e  10.10.6.66   60
2212  2026-12-09 10:14:11.419207  10.10.1.53  62  0x5c1e  10.10.1.80   3600  1
```

- Both answers claim to come from the DNS server (`10.10.1.53`) and share the same ID. But **the first one has an IP TTL of 64**. The server sits beyond a router, so a genuine reply should arrive with 63 (or 62 during the attack). This packet was built on the same LAN.
- The first answer gives the attacker's address `10.10.6.66` with a record TTL of 60 seconds. The real answer is `10.10.1.80`, 3600 seconds.
- Wireshark marks **the second (real) answer** with `dns.retransmit_response` (DNS response retransmission). That only means another reply with the same ID arrived. **It doesn't mean the one marked "retransmission" is the fake.** If anything, use the marker as a clue for finding forgery races.

**Stopping it**: randomising the source port of DNS queries (the default since the Kaminsky attack in 2008), DNSSEC validation, encrypting between PC and resolver (DNS over TLS or HTTPS), and the LAN protections in section 3.

### 5.3 Rogue DHCP servers { #rogue-dhcp }

DHCP requests are broadcast too, so an attacker who sends an OFFER before the real server can set the PC's **IP, gateway and DNS server** as they like. Hand out the attacker's address as gateway or DNS and there's no need for section 3 or 5.2 at all.

**Traces in a pcap**: **more than one OFFER** for a single DISCOVER, from different server IDs (DHCP option 54). Also check whether the DHCP server, gateway and DNS in the PC's settings (`ipconfig /all`) differ from the company standard.

**(Illustrative output)**

```text
$ tshark -r lan-uplink.pcap -Y 'dhcp.option.dhcp==2' -T fields -e frame.time -e eth.src -e dhcp.option.dhcp_server_id -e dhcp.option.router -e dhcp.option.domain_name_server
2026-12-09 08:31:07.004  00:1c:42:0a:06:42  10.10.6.66  10.10.6.66  10.10.6.66
2026-12-09 08:31:07.021  00:1c:42:fe:00:01  10.10.6.1   10.10.6.1   10.10.1.53
```

**Stopping it**: DHCP snooping (only DHCP replies from trusted ports get through).

## 6. Three common principles { #themes }

The attacks so far come down to three principles.

1. **Overwriting caches**: devices keep ARP caches, MAC tables and DNS caches for performance. Send forged information repeatedly and the cache changes.
2. **Answering first**: broadcast questions like ARP and DHCP, and UDP queries, generally **trust the first reply**. A nearby attacker has the edge.
3. **Abusing automatic configuration**: many settings are worked out automatically from what's seen on the network. Send that information, and the settings change.

Other attacks built on the same principles:

| Attack | What it does | Traces and countermeasures |
| --- | --- | --- |
| STP manipulation | Fake BPDUs make the attacker the root bridge, changing traffic paths | Topology change logs on switches; BPDU Guard, Root Guard |
| Forged ICMP Redirect | A fake Redirect saying "use a different router" | ICMP type 5 in pcaps; configure hosts not to accept Redirects |
| IRDP spoofing | Fake router advertisements (IPv4) change the default route | An old feature; switch it off |
| **[Supplement] Forged IPv6 RA** | A fake router advertisement (RA) changes the IPv6 default gateway and DNS. Even on networks believed to be IPv4-only, PCs usually have IPv6 switched on | Watch ICMPv6 type 134; RA Guard and DHCPv6 Guard on switches |
| **[Supplement] Abusing name-resolution protocols** | When Windows can't find a name in DNS and asks the LAN via LLMNR, NBT-NS or mDNS, the attacker answers and harvests authentication | UDP 5355, 137 or 5353 replies from an unusual host; switch these protocols off |

## 7. Knowing the attack tools { #tools }

Investigators need to know these tools so they can recognise **the shape of the traces**. This is about what each tool does, not how to use it.

| Tool | What it does | Worth knowing |
| --- | --- | --- |
| **Bettercap** | Gets in the middle via forged ARP, DNS, DHCPv6 and so on, then runs modules for credential harvesting, logging HTTPS hostnames, transparent proxying and more. Also has wireless and Bluetooth features | **[Correction]** Since 2.0 in 2018 it's been **rewritten in Go** (1.x before that was Ruby) |
| **Ettercap** | The leading MITM tool of the generation before Bettercap | Updates have long been sparse. Its name turns up often in older incident records |
| **dsniff suite** | Interception tools such as `arpspoof`, `dnsspoof` and `macof` (MAC flooding), tools that harvest plaintext credentials, mail and files, plus `webmitm` and `sshmitm`, which target weak certificate and host-key checking | Old, but simple enough that it's still used for both teaching and attacks |
| **Yersinia** | Layer 2 protocol attacks: STP, CDP, DTP, DHCP, HSRP, 802.1Q, 802.1X, ISL, VTP | Goes after protocols nobody usually watches. Switch logs matter |

## 8. Interpreting it in a real investigation { #in-practice }

Pulling this case together, the order of work is:

1. **Volatile evidence first**: grab the ARP caches of the victim PC and other PCs on the same VLAN, and the switch's MAC address table and recent logs (DAI, MAC flapping, port security) straight away. They're gone within minutes to hours.
2. **Line up the times**: put the time the staff member said things "dropped out", the switch logs, HR system access records and when the account was used elsewhere into one table.
3. **Find the attacking device**: attacker MAC → switch port (MAC table) → cabling register → the physical device. Look up that MAC's name and user in DHCP records and NAC/802.1X records. MACs are easy to change, so the port and physical location are more reliable.
4. **Set the scope**: check whether other PCs on the same VLAN used the attacker's MAC as their gateway in the same window, and whether any other accounts crossed in plaintext; reset passwords for all affected accounts.
5. **Remember sensor placement**: the attack happens **inside the same LAN**. A sensor at the internet exit sees neither the ARP nor DNS forgery inside the LAN. You need a port mirror or tap in the user segment.

## 9. Updates as of 2026 { #updates-2026 }

- **[Supplement] The effect of encryption becoming the default**: with HTTPS, SMB encryption and encrypted DNS more widespread, getting in the middle rarely yields plaintext. So attackers go after **plaintext services that remain** (old internal web apps, printers, management interfaces), as in this case, or **ways of relaying authentication** (abusing name-resolution protocols as in section 6, NTLM relay).
- **[Supplement] Don't forget IPv6**: many company LANs reckon they "don't use" IPv6, but PCs have it on by default. Forged RA and DHCPv6 sidestep IPv4 defences (DAI) entirely. Check that your sensors and switch settings cover IPv6 as well.
- **[Correction] Tool details**: Bettercap is written in Go, not Ruby (since 2.0, February 2018). Some material lists "802.2X" among Yersinia's supported protocols; it should be 802.1X.

## 10. Summary { #summary }

- MITM is used by attackers and investigators alike. Attackers have to **change the environment covertly**, which leaves traces.
- **ARP spoofing**: two MACs for one IP, unprompted repeated replies, changed destination MACs, TTL down by one, ICMP Redirects, restore ARP at the end. Distinguish it from false positives like failover.
- **Port stealing and MAC flooding**: switch logs (MAC flapping, port security violations) and users' "dropout" symptoms.
- **First UDP reply**: two different answers with one ID, an odd IP TTL. Wireshark's "retransmission" marker may well sit on the genuine reply. Rogue DHCP shows as two OFFERs.
- Evidence isn't just pcaps. Secure **ARP caches, switch MAC tables and logs, and DHCP records** quickly.

## Review questions { #review }

**Question 1. (Failover or attack?)** In one capture, the MAC for gateway `10.10.6.1` changes once at 09:00 and stays put. In another, the same reply repeats every two seconds from 10:12 to 10:31 and then reverts to the original MAC. How do you read each?

??? success "Answer and explanation"
    The first **changes once and settles**, so it's most likely failover of redundant equipment (VRRP, HSRP) or a hardware swap. Check it against the network team's change and incident records. The second, with **unprompted replies repeating at a short interval** and **reverting at the end**, is the classic shape of ARP spoofing. Corroborate it with TTL changes, ICMP Redirects and switch DAI logs.

**Question 2. (TTL)** During the attack, the TTL of packets from the HR system went from 63 to 62. Why, and could an attacker remove this trace?

??? success "Answer and explanation"
    The attacker's machine passed each packet on one more time, like a router, so the TTL dropped by one. If the attacker bumped the TTL up by one when forwarding, this trace could disappear. So TTL is evidence that's **a strong lead when present, but its absence doesn't mean there was no attack**. Read it alongside the other traces (ARP, Redirects, switch logs).

**Question 3. (Two DNS answers)** Of two DNS answers with the same ID, Wireshark has marked the second "DNS response retransmission". A colleague says, "The one marked as a retransmission is the fake." Are they right?

??? success "Answer and explanation"
    **No.** The marker just means "another reply with the same ID arrived"; it doesn't decide which is genuine. In a forgery race **the fake usually arrives first**, so if anything, suspect the first answer. Decide by comparing IP TTL (was the packet built on the same LAN?), the content of the answer (is it the attacker's address?), the record TTL, and the server's usual reply format.

**Question 4. (Sensor placement)** The company only has a packet sensor at the internet exit. Could the evidence for this case be found there?

??? success "Answer and explanation"
    **Mostly not.** ARP, port stealing and DNS forgery within the LAN all happen inside the same LAN and never reach the exit sensor. The HR system is an internal server too, so its traffic doesn't cross the exit. You need switch logs, the PCs' ARP caches, DHCP records and a port mirror in the user segment. This case is a good reason to recommend adding a sensor or switch log collection in the user segment.

**Question 5. (The fundamental fix)** If you could do only one, would you switch on DAI or move the HR system to HTTPS first?

??? success "Answer and explanation"
    There's no single right answer, but the direct cause of this incident is **plaintext HTTP Basic authentication**, so moving to HTTPS is the more fundamental fix. Measures that stop people getting in the middle (DAI) only block that method on that LAN; encryption protects the content and credentials whatever the method. Ideally do both: DAI also cuts down other plaintext services' exposure and DNS and DHCP forgery.

## References { #references }

- Field names in the example output were checked with tshark 4.2.2's `tshark -G fields` (`arp.duplicate-address-detected`, `arp.duplicate-address-frame`, `arp.packet-storm-detected`, `dns.retransmit_response`, `dns.unsolicited`). Checked: 14 December 2026.
- RFC 826, [An Ethernet Address Resolution Protocol](https://www.rfc-editor.org/rfc/rfc826). Checked: 14 December 2026.
- Simone Margaritelli, [All hail bettercap 2.0, one tool to rule them all](https://www.evilsocket.net/2018/02/27/All-hail-bettercap-2-0-one-tool-to-rule-them-all/) (rewritten from Ruby in Go, 27 February 2018). Checked: 14 December 2026.
- Kali Linux Tools, [yersinia](https://www.kali.org/tools/yersinia) (supported protocols, 0.8.2). Checked: 14 December 2026.
- Wireshark Bugzilla, [Bug 6195: Duplicate IP address detection in ARP frames](https://bugs.wireshark.org/bugzilla/show_bug.cgi?id=6195) (discussion of the limits of duplicate-IP detection). Checked: 14 December 2026.
- RFC 6105, [IPv6 Router Advertisement Guard](https://www.rfc-editor.org/rfc/rfc6105). Checked: 14 December 2026.
- RFC 5452, [Measures for Making DNS More Resilient against Forged Answers](https://www.rfc-editor.org/rfc/rfc5452) (source port and ID randomisation). Checked: 14 December 2026.
- In this series: [Lesson 1.11](../part-1/network-evidence-acquisition.md) (evidence acquisition and sensor placement), [Lesson 5.3](tls-profiling.md) (reading size and timing), [Lesson 5.7](tls-inspection.md) (TLS interception).

!!! note "About this page"
    These are personal study notes, rewritten from a range of learning materials. All output in this lesson is constructed for illustration and was not produced by running anything. The case, names and addresses are hypothetical.
