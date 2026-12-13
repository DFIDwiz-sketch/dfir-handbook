---
title: "4.5 — Wireless basics: BSS, ESS and IBSS, monitor mode and capture gear"
tags:
  - training
  - network-forensics
  - wireless
  - "802.11"
---

# 4.5 — Wireless basics: BSS, ESS and IBSS, monitor mode and capture gear { #wireless-basics }

!!! abstract "What this lesson covers"
    - Why wireless is a "weak link" for attackers: a medium that spreads, eavesdropping nobody can detect, and distance
    - The four operating modes of a wireless card (master, managed, ad hoc, monitor) and **how a managed-mode capture differs from a monitor-mode capture**
    - Terminology: SSID, BSS and BSSID, ESS, IBSS
    - Choosing capture gear, capturing in monitor mode on Linux, Windows and macOS, the tools, and the value of wireless controller records
    - **[Changed]** AirPcap discontinued; macOS `airport` command on its way out
    - Lab: from a 60-second monitor-mode capture of one office floor, build a list of networks, find **a suspicious AP using the corporate name**, and read hidden SSIDs and probe requests (run first-hand)
    - [Caution] What you miss when the sensor hops between channels (checked first-hand)

!!! note "Lab environment and conventions"
    This working environment is a cloud virtual machine with **no wireless card**. So the lab capture was built by generating 802.11 frames (with radiotap headers) using Python 3.13 and scapy 2.8.0, and analysed with tshark and capinfos 4.2.2. **(Lab output)** was produced on the afternoon of 12 December 2026 (KST). The commands that put a real card into monitor mode (`iw`, `airmon-ng` and so on) **could not be run** here and are explained from the official documentation. The case is **(hypothetical)**; network names and addresses are made up.

## 1. The situation: "The work Wi-Fi sometimes asks for a password" { #situation }

**(Hypothetical case)** On 17 November, several people in the third-floor sales team tell the help desk the same thing: "When my laptop joins `CORP-WiFi` it sometimes pops up **a box asking for the Wi-Fi password**. Normally it just connects without asking anything." One of them adds, "I didn't know what it wanted, so I tried my work password."

`CORP-WiFi` is an **enterprise (802.1X)** network that authenticates with each person's work account, so a box asking for a shared password should never appear. At 11 am the next day the security team takes a single USB wireless adapter, switched into monitor mode, to the third floor and captures the surrounding wireless traffic for **60 seconds**. This lesson covers the basic concepts, then looks at what that capture shows. Frame structure comes in more depth in lesson 4.6, and traces of attacks in lesson 4.7.

## 2. Why is wireless a weak link? { #why-wireless }

**Analogy: phone calls versus a loudspeaker.** A switched wired network is like everyone talking on their own desk phone. To hear a neighbour's call you'd have to tap the line, and that leaves traces (like the ARP spoofing in Part 2). Wireless is **a loudspeaker announcement**. Radio goes through walls into corridors, the car park and the building next door, and anyone with a receiver switched on can hear it.

**Where the analogy breaks down.** Most wireless traffic is encrypted these days, so hearing the announcement doesn't mean you understand **what's said**. But a lot of **management information** floats around in the clear: who is looking for which network name, which devices joined and left and when, and how much they sent.

From an attacker's point of view, wireless is attractive because:

- **Eavesdropping is completely passive.** A receiver in monitor mode transmits nothing, so nobody nearby can detect it electronically.
- **The gear is cheap and easy to get.** A laptop's built-in card, or a USB adapter and antenna bought online, is enough.
- **There's no need to get into the building.** With a directional antenna you can listen from a fair distance. Attacks that **send** forged frames need to be closer, but in a city a 100-metre radius takes in cafes, offices and car parks. A small device can be hidden on site and controlled from further away.
- **It can be over quickly.** Even if an attack disrupts users, the attacker can get what they want before people start complaining.

## 3. The four operating modes of a wireless card { #modes }

| Mode | Also called | What it does | What a capture shows |
| --- | --- | --- | --- |
| Master | Infrastructure mode, AP mode | Takes charge of a channel and SSID, decides who may join, and manages who transmits when and for how long | (the AP's own records) |
| Managed | Station mode, client mode | Joins an AP and follows its instructions (encryption, disconnection and so on). The default for laptops and phones | The device's own traffic, **looking like Ethernet**. No 802.11 headers or management frames |
| Ad hoc | IBSS | Devices talk directly with no AP. Set-up networks for printers and IoT devices, some device-to-device transfers | Those devices' traffic |
| Monitor | RFMON | **Transmits nothing** and listens to every 802.11 frame on that frequency (channel) | Management, control and data frames from every nearby AP and device, plus radiotap information (signal strength, channel) |

**If you start Wireshark in managed mode**, the card converts 802.11 frames into Ethernet frames before handing them to the operating system, so the capture looks exactly like a wired one. You see only your own PC's traffic (after decryption), not the AP's beacons or anyone else's frames.

**Monitor mode** is the opposite. You receive every nearby 802.11 frame, but encrypted data frames stay **encrypted** (without the key you can't see inside), and you can only listen to **one channel** at a time. That's why monitor-mode tools either hop quickly between channels (channel hopping) or use several cards, one per channel.

!!! tip "Promiscuous mode isn't monitor mode"
    Promiscuous mode means "also accept frames not addressed to me **on the network I've already joined**". Monitor mode means "accept every frame in the air **without joining any network**". Turning on promiscuous mode on a wireless card usually still won't show you other people's traffic (each device has its own encryption key, or the card filters it out).

## 4. Terminology: SSID, BSS, ESS, IBSS { #terms }

| Term | Meaning | Example (this lab) |
| --- | --- | --- |
| **SSID** | The network name people see. Up to 32 bytes; several APs can use the same name | `CORP-WiFi` |
| **BSS** (Basic Service Set) | One AP and the devices joined to it. The basic unit of 802.11 | AP `ap-3f-02` and the laptop joined to it |
| **BSSID** | The BSS identifier. In infrastructure mode it's **the MAC address of the AP's radio** | `00:22:1c:30:02:10` |
| **ESS** (Extended Service Set) | Several APs (BSSs) sharing **the same SSID** and connected to the same internal network, so people can move around the building without dropping off (roaming) | `CORP-WiFi` on the three third-floor APs |
| **IBSS** (Independent BSS) | An ad hoc network devices form without an AP. Its BSSID is a randomly chosen "locally administered" address | `PRN-SETUP-3F` |

Keep two things in mind.

- **An SSID proves nothing.** Anyone can give any AP the name `CORP-WiFi`. That's the heart of this case.
- **One AP often uses several BSSIDs.** It might broadcast `CORP-WiFi` and `CORP-Guest` from the same radio, changing only the last digits of the MAC address. "Number of BSSIDs = number of APs" doesn't hold. An AP that uses 2.4 GHz and 5 GHz (and 6 GHz) has separate BSSIDs per band as well.

## 5. Capture gear and tools { #gear }

### 5.1 The law comes first { #legal }

!!! danger "Before you capture anyone else's wireless"
    Intercepting the **content** of other people's communications without consent is an offence in many countries; examples are Australia's Telecommunications (Interception and Access) Act 1979 and Korea's Protection of Communications Secrets Act. In some countries, merely **possessing** these tools and gear can be a problem. Investigate only **within the scope your organisation has authorised** (place, time, target networks), and keep the authorisation on file. When taking gear overseas, check that country's laws and, if needed, carry a letter from your employer explaining what the equipment is and why you have it.

### 5.2 Choosing a wireless card { #adapter }

- The first requirement is **a driver that supports monitor mode**. Support depends on the chipset and driver, so check before you buy.
- **Linux** is the easiest platform: broad driver support, with `iw` and libpcap available out of the box.
- **USB adapters** can be plugged in several at a time to cover different channels, which makes them more useful for investigations than an internal card. High-power USB adapters with swappable external antennas (from Alfa and others) are widely used in investigations and penetration testing.
- To capture the newer band (6 GHz) and standards (Wi-Fi 6E, Wi-Fi 7), check separately that the **driver's monitor-mode support** works on that band, not just the card.

### 5.3 Turning on monitor mode by platform { #enable-monitor }

**Linux.** There's no wireless card in this environment, so the commands below **were not run**. Device names (`wlan0`, `phy0`) vary from system to system.

```sh
iw list | grep -A10 'Supported interface modes'   # look for 'monitor'
sudo ip link set wlan0 down
sudo iw dev wlan0 set type monitor
sudo ip link set wlan0 up
sudo iw dev wlan0 set channel 6
sudo dumpcap -i wlan0 -w survey.pcapng              # 802.11 frames with radiotap headers
```

`airmon-ng start wlan0` from the Aircrack-ng suite does all this in one go, and `airmon-ng check kill` stops processes that get in the way (NetworkManager and so on). You can also switch on monitor mode as you start a capture with the `-I` (`--monitor-mode`) option of Wireshark, tshark and dumpcap. To hop between channels, use a tool that does it for you, such as Kismet, or run a short script alongside that repeats `iw dev wlan0 set channel N`.

**Windows.** **[Changed]** Capturing 802.11 frames on Windows used to mean a dedicated USB adapter called AirPcap. AirPcap's end of availability was announced in October 2017 and sales ended on 1 January 2018. Today, if you tick "Support raw 802.11 traffic (and monitor mode) for wireless adapters" (`/dot11_support`) when installing **Npcap**, a **Monitor Mode** checkbox appears in Wireshark's Capture Options for cards and drivers that support it. If you see a horizontal line instead of the checkbox, that card doesn't. The Npcap guide advises switching on monitor mode in Wireshark rather than with `WlanHelper.exe` (if WlanHelper does it, Wireshark captures in Ethernet mode and gets nothing).

**macOS.** **[Changed]** You used to be able to capture with the hidden `airport` command (`sudo airport en0 sniff 6`), which wrote its output to `/tmp/airportSniff*.cap` when you stopped it. From macOS 14.4 the command only prints a warning that it "is deprecated and will be removed in a future release" and points you to the **Wireless Diagnostics** app or the `wdutil` command. Wireless Diagnostics has a sniffer window where you choose a channel to capture. For details of the AP you're connected to, hold down Option and click the Wi-Fi icon in the menu bar.

### 5.4 The tools { #tools }

| Tool | Use |
| --- | --- |
| Wireshark / tshark / dumpcap | Capturing and decoding 802.11 frames. The staple tools of this series |
| tcpdump | Capturing on a monitor-mode interface (`-I`), quick checks |
| Kismet | Passive wireless monitoring and surveys: channel hopping, lists of networks and devices, GPS for mapping |
| Aircrack-ng suite | `airmon-ng` (monitor mode), `airodump-ng` (listing and capture) and more. Originally WEP/WPA auditing tools |
| Site survey tools | Plot signal strength over a floor plan to find dead spots and **unknown APs** (NetSpot, inSSIDer and others) |
| Spectrum analysers | Find noise and sources of interference in a band, including non-802.11 radio |

!!! note "The scope of wireless in this series"
    Lessons 4.5 to 4.7 cover **Wi-Fi (802.11)** only. Bluetooth and BLE, ZigBee and mobile networks (LTE, 5G) each have their own gear and methods. For Bluetooth and BLE, a dedicated receiver such as the Ubertooth One produces pcaps that Wireshark can read, so if a case involves those devices, bring in specialist tools and people for that area.

### 5.5 Wireless controller records { #controller }

Organisations with many APs usually manage them centrally with a **wireless controller** (or a cloud management service). Once the preserve of large networks, these are now common in mid-sized ones too. For an investigator, controller records are a goldmine:

- **Rogue AP detection**: APs that aren't ours but broadcast our SSID, unknown APs plugged into the wired network
- Neighbouring APs (a baseline of what's normal)
- Client inventory and behaviour: which device joined and left which AP and when, and **movement inferred from AP changes**
- Signal strength per AP and client, and channel changes due to congestion or interference

Most can send events by syslog, so collecting them into central logging (Part 2) as a matter of course means they're ready when an incident happens. A 60-second capture is "right now"; controller records are "the last few weeks".

## 6. Lab: reading a 60-second survey of the third floor { #lab }

### 6.1 The lab data { #lab-data }

Assume the sensor listened to channels 1, 6, 11, 36 and 44 **for 200 ms each in turn** (one full cycle a second). The third floor's wireless set-up is below. The list is **the answer**, so keep it hidden at first and find things in the capture yourself.

??? note "What's in the lab data (answer)"
    - Three company APs (`ap-3f-01` to `03`, channels 1, 6 and 36), each broadcasting `CORP-WiFi` (802.1X) and `CORP-Guest` (WPA3-Personal, SAE)
    - The facilities team's CCTV management network (channel 44, hidden SSID, PSK)
    - A `CORP-WiFi` on channel 11 (PSK) that isn't in the asset register
    - An ad hoc network `PRN-SETUP-3F` on channel 11 (no encryption)
    - The neighbouring company's `NEXTDOOR-5G` (weak signal)
    - One company laptop (joined to `ap-3f-02`, sending and receiving data), one facilities tablet, and phones using random MAC addresses

??? example "mk45.py (builds the lab capture; needs scapy)"
    ```python
    #!/usr/bin/env python3
    """mk45.py (lab 4.5, hypothetical case): a 60-second monitor-mode survey of one office floor with a
    channel-hopping sensor, plus what the same laptop captured on its own interface (managed mode).
    Usage: python3 mk45.py OUTDIR   (needs scapy)"""
    import sys, os, random
    from scapy.all import (RadioTap, Dot11, Dot11Beacon, Dot11ProbeReq, Dot11ProbeResp, Dot11Elt, Dot11EltRates,
                           Dot11EltDSSSet, Dot11EltRSN, AKMSuite, RSNCipherSuite, Dot11QoS, Ether, IP, UDP, TCP, DNS,
                           DNSQR, DNSRR, PcapWriter, conf)

    random.seed(45)
    OUT = sys.argv[1]
    os.makedirs(OUT, exist_ok=True)
    T0 = 1794967200.0                     # 2026-11-18 02:00:00 UTC = 11:00 KST
    FREQ = {1: 2412, 6: 2437, 11: 2462, 36: 5180, 44: 5220}
    HOP = [1, 6, 11, 36, 44]              # the sensor changes channel every 200 ms
    DWELL = 0.2

    def channel_at(t):
        return HOP[int((t - T0) / DWELL) % len(HOP)]

    def radiotap(ch, dbm):
        flags = 0x00a0 if ch < 15 else 0x0140          # 2.4 GHz CCK / 5 GHz OFDM
        return RadioTap(present='Flags+Rate+Channel+dBm_AntSignal', Flags=0, Rate=2 if ch < 15 else 12,
                        ChannelFrequency=FREQ[ch], ChannelFlags=flags, dBm_AntSignal=dbm)

    def rsn(akm):
        """akm: 1 = 802.1X, 2 = PSK, 5 = 802.1X-SHA256, 8 = SAE. MFP capable/required follows WPA3 practice."""
        akms = [AKMSuite(suite=a) for a in akm]
        mfp = 0x00c0 if 8 in akm else (0x0080 if 5 in akm else 0)
        return Dot11EltRSN(group_cipher_suite=RSNCipherSuite(cipher=4), nb_pairwise_cipher_suites=1,
                           pairwise_cipher_suites=[RSNCipherSuite(cipher=4)], nb_akm_suites=len(akms),
                           akm_suites=akms, mfp_capable=1 if mfp else 0, mfp_required=1 if mfp == 0x00c0 else 0)

    #        BSSID                SSID            ch  dBm  capability   security
    BSS = [('00:22:1c:30:01:10', 'CORP-WiFi',      1, -48, 'ESS+privacy', [1, 5]),
           ('00:22:1c:30:01:11', 'CORP-Guest',     1, -48, 'ESS+privacy', [8]),
           ('00:22:1c:30:02:10', 'CORP-WiFi',      6, -61, 'ESS+privacy', [1, 5]),
           ('00:22:1c:30:02:11', 'CORP-Guest',     6, -61, 'ESS+privacy', [8]),
           ('00:22:1c:30:03:10', 'CORP-WiFi',     36, -57, 'ESS+privacy', [1, 5]),
           ('00:22:1c:30:03:11', 'CORP-Guest',    36, -57, 'ESS+privacy', [8]),
           ('00:22:1c:30:04:10', '',              44, -66, 'ESS+privacy', [2]),       # hidden SSID
           ('b8:27:eb:5a:07:c3', 'CORP-WiFi',     11, -39, 'ESS+privacy', [2]),       # not in the AP inventory
           ('1a:6f:22:90:3e:01', 'PRN-SETUP-3F',  11, -70, 'IBSS',        None),      # ad-hoc (IBSS)
           ('00:16:b4:71:aa:20', 'NEXTDOOR-5G',   36, -82, 'ESS+privacy', [2])]
    HIDDEN_NAME = 'FAC-CCTV'

    pkts = []
    def add(t, ch, dbm, frame):
        if channel_at(t) == ch:                         # only what the sensor hears on its current channel
            p = radiotap(ch, dbm + random.randint(-3, 3)) / frame
            p.time = t
            pkts.append(p)

    def ies(ssid, ch, sec):
        e = Dot11Elt(ID='SSID', info=ssid.encode()) / Dot11EltRates(rates=[0x82, 0x84, 0x8b, 0x96] if ch < 15 else [0x8c, 0x98, 0xb0])
        e /= Dot11EltDSSSet(channel=ch)
        return e / rsn(sec) if sec else e

    seq = {}
    def sc(mac):
        seq[mac] = (seq.get(mac, random.randint(0, 4000)) + 1) % 4096
        return seq[mac] << 4

    # beacons every 102.4 ms
    for bssid, ssid, ch, dbm, cap, sec in BSS:
        t = T0 + random.uniform(0, 0.1)
        ts = random.randint(10**9, 10**11)
        while t < T0 + 60:
            da = 'ff:ff:ff:ff:ff:ff'
            add(t, ch, dbm, Dot11(type=0, subtype=8, addr1=da, addr2=bssid, addr3=bssid, SC=sc(bssid)) /
                Dot11Beacon(timestamp=ts + int((t - T0) * 1e6), beacon_interval=100, cap=cap) / ies(ssid, ch, sec))
            t += 0.1024

    # clients scanning: one sweep across all channels every so often
    CLIENTS = [('00:23:4a:11:22:33', ['CORP-WiFi', 'Home-5G', 'CafeFree_WiFi'], 5.0, -52),   # corp laptop, real MAC
               ('da:a1:19:4e:77:02', [''], 7.0, -63),                                          # phone, randomised MAC
               ('6e:0c:f1:83:15:9b', [''], 9.0, -71),
               ('00:20:67:77:00:42', [HIDDEN_NAME], 3.0, -60)]                                # facilities tablet
    for mac, ssids, every, dbm in CLIENTS:
        t = T0 + random.uniform(0, every)
        while t < T0 + 60:
            src = mac if not mac.startswith(('da', '6e')) else '%02x:%02x:%02x:%02x:%02x:%02x' % (
                (random.randint(0, 255) & 0xfc) | 0x02, *[random.randint(0, 255) for _ in range(5)])
            for ch in HOP:                               # the client visits every channel briefly
                for s in ssids:
                    tp = t + HOP.index(ch) * 0.03 + random.uniform(0, 0.005)
                    add(tp, ch, dbm, Dot11(type=0, subtype=4, addr1='ff:ff:ff:ff:ff:ff', addr2=src, addr3='ff:ff:ff:ff:ff:ff', SC=sc(src)) /
                        Dot11ProbeReq() / Dot11Elt(ID='SSID', info=s.encode()) / Dot11EltRates(rates=[0x82, 0x84, 0x8b, 0x96]))
                    for bssid, ssid, bch, bdbm, cap, sec in BSS:   # APs that carry the name answer
                        real = HIDDEN_NAME if (ssid == '' and bssid.endswith('04:10')) else ssid
                        hidden = ssid == '' and cap != 'IBSS'
                        if bch == ch and cap != 'IBSS' and ((s == '' and not hidden) or s == real):   # a hidden AP answers only its own name
                            add(tp + 0.002, ch, bdbm, Dot11(type=0, subtype=5, addr1=src, addr2=bssid, addr3=bssid, SC=sc(bssid)) /
                                Dot11ProbeResp(timestamp=random.randint(10**9, 10**11), beacon_interval=100, cap=cap) / ies(real, ch, sec))
            t += every + random.uniform(-0.7, 0.7)

    # the laptop is associated to ap-3f-02 (channel 6): protected QoS data in both directions
    LAPTOP, AP2 = '00:23:4a:11:22:33', '00:22:1c:30:02:10'
    GW = '00:22:1c:00:00:01'                              # wired gateway MAC behind the AP
    t = T0 + 0.3
    while t < T0 + 60:
        up = random.random() < 0.4
        body = Dot11QoS() / bytes(random.randbytes(random.choice([76, 92, 120, 517, 1380])))
        if up:
            f = Dot11(type=2, subtype=8, FCfield='to_DS+protected', addr1=AP2, addr2=LAPTOP, addr3=GW, SC=sc(LAPTOP)) / body
        else:
            f = Dot11(type=2, subtype=8, FCfield='from_DS+protected', addr1=LAPTOP, addr2=AP2, addr3=GW, SC=sc(AP2)) / body
        add(t, 6, -52 if up else -61, f)
        t += random.expovariate(25)

    pkts.sort(key=lambda p: p.time)
    w = PcapWriter(OUT + '/survey-3F_monitor.pcap', linktype=127, sync=True)
    for p in pkts:
        w.write(p)
    w.close()

    # what the laptop itself saw in managed mode: plain Ethernet frames, no 802.11 headers
    m = []
    def eth(t, src, dst, l3):
        p = Ether(src=src, dst=dst) / l3
        p.time = t
        m.append(p)
    LIP, DNS_IP = '10.10.6.44', '10.10.1.53'
    for i, (name, ip) in enumerate([('intranet.corp.example', '10.10.1.80'), ('login.cloud-suite.example', '198.51.100.210')]):
        t = T0 + 12 + i * 9
        q = random.randint(1, 65535); sp = random.randint(40000, 60000)
        eth(t, LAPTOP, GW, IP(src=LIP, dst=DNS_IP) / UDP(sport=sp, dport=53) / DNS(id=q, rd=1, qd=DNSQR(qname=name)))
        eth(t + 0.004, GW, LAPTOP, IP(src=DNS_IP, dst=LIP) / UDP(sport=53, dport=sp) / DNS(id=q, qr=1, ra=1, qd=DNSQR(qname=name), an=DNSRR(rrname=name, rdata=ip, ttl=300)))
        cp = random.randint(40000, 60000)
        eth(t + 0.01, LAPTOP, GW, IP(src=LIP, dst=ip) / TCP(sport=cp, dport=443, flags='S', seq=1000))
        eth(t + 0.02, GW, LAPTOP, IP(src=ip, dst=LIP) / TCP(sport=443, dport=cp, flags='SA', seq=5000, ack=1001))
        eth(t + 0.021, LAPTOP, GW, IP(src=LIP, dst=ip) / TCP(sport=cp, dport=443, flags='A', seq=1001, ack=5001))
    w = PcapWriter(OUT + '/laptop-wlan0_managed.pcap', linktype=1, sync=True)
    for p in m:
        w.write(p)
    w.close()
    print(len(pkts), 'monitor frames,', len(m), 'managed frames')
    ```

```sh
cd ~/lab45                    # keep mk45.py and survey45.py here
python3 mk45.py data          # with a Python that has scapy
md5sum data/*.pcap
```

**(Lab output)**

```text
1573 monitor frames, 10 managed frames
66d96d02e53eec5f182fcea173f9eacb  data/laptop-wlan0_managed.pcap
0a74860898f0b4248d5416ba5c7e08ee  data/survey-3F_monitor.pcap
```

### 6.2 First look: the capture formats differ { #first-look }

```sh
cd ~/lab45/data
capinfos survey-3F_monitor.pcap | grep -E 'encap|Number of packets|First|Last'
capinfos laptop-wlan0_managed.pcap | grep encap
tshark -r survey-3F_monitor.pcap | head -3
```

**(Lab output)**

```text
File encapsulation:  IEEE 802.11 plus radiotap radio header
Number of packets:   1573
First packet time:   2026-11-18 02:00:00.000442
Last packet time:    2026-11-18 02:00:59.933912
File encapsulation:  Ethernet
    1   0.000000 00:22:1c:30:01:11 → Broadcast    802.11 100 Beacon frame, SN=3063, FN=0, Flags=........, BI=100, SSID="CORP-Guest"
    2   0.026746 00:22:1c:30:01:10 → Broadcast    802.11 103 Beacon frame, SN=336, FN=0, Flags=........, BI=100, SSID="CORP-WiFi"
    3   0.102400 00:22:1c:30:01:11 → Broadcast    802.11 100 Beacon frame, SN=3064, FN=0, Flags=........, BI=100, SSID="CORP-Guest"
```

- The survey capture's format is **"IEEE 802.11 plus radiotap radio header"**. Radiotap is a header added by the receiving card, carrying **radio information** such as channel (frequency), signal strength (dBm) and data rate. It isn't part of the frame that travelled through the air; it's **the receiver's observation**.
- The capture the laptop took on its own interface is plain **Ethernet** (managed mode, section 3).
- The first frames are **beacons**: management frames in which an AP announces "there's a network like this here", usually about ten times a second (BI=100, roughly every 102.4 ms).

### 6.3 Building a list of networks { #network-list }

This short script pulls the BSSID, channel, type (ESS/IBSS), security, average signal strength and SSID out of the beacons into a table. tshark 4.2 prints the SSID as hex (an SSID can be any bytes), so the script turns it back into text. tshark prints a hidden SSID as `<MISSING>`.

??? example "survey45.py"
    ```python
    #!/usr/bin/env python3
    """survey45.py: summarise a monitor-mode capture: networks from beacons, and who probed for what.
    Usage: python3 survey45.py capture.pcap"""
    import sys, subprocess
    from collections import defaultdict

    AKM = {'1': '802.1X', '2': 'PSK', '5': '802.1X-SHA256', '8': 'SAE'}

    def fields(flt, *names):
        out = subprocess.run(['tshark', '-r', sys.argv[1], '-Y', flt, '-T', 'fields', '-E', 'separator=/t',
                              *sum((['-e', n] for n in names), [])], capture_output=True, text=True).stdout
        return [line.split('\t') for line in out.splitlines()]

    def ssid(hexstr):
        """tshark 4.2 prints the SSID as hex; an empty (hidden or wildcard) SSID shows as <MISSING>."""
        try:
            return bytes.fromhex(hexstr).decode('utf-8', 'replace')
        except ValueError:
            return ''

    def randomised(mac):
        return int(mac[:2], 16) & 0x02 != 0          # "locally administered" bit

    nets = {}
    sig = defaultdict(list)
    for bssid, ch, ibss, akm, s, dbm in fields('wlan.fc.type_subtype == 0x0008', 'wlan.bssid', 'wlan_radio.channel',
                                                'wlan.fixed.capabilities.ibss', 'wlan.rsn.akms.type', 'wlan.ssid',
                                                'radiotap.dbm_antsignal'):
        sec = '+'.join(AKM.get(a, a) for a in akm.split(',')) if akm else 'open'
        nets[bssid] = (ch, 'IBSS' if ibss == 'True' else 'ESS', sec, ssid(s) or '<hidden>')
        sig[bssid].append(int(dbm))
    print(f'{"BSSID":<18} {"ch":>3} {"type":<4} {"security":<20} {"dBm":>4} {"beacons":>7}  SSID')
    for b, (ch, kind, sec, s) in sorted(nets.items(), key=lambda x: (x[1][3], int(x[1][0]))):
        print(f'{b:<18} {ch:>3} {kind:<4} {sec:<20} {sum(sig[b]) // len(sig[b]):>4} {len(sig[b]):>7}  {s}')

    print()
    probes = defaultdict(set)
    for sa, s in fields('wlan.fc.type_subtype == 0x0004', 'wlan.sa', 'wlan.ssid'):
        probes[sa].add(ssid(s) or '(any)')
    print(f'{"client":<18} {"random?":<7}  probed for')
    for sa, names in sorted(probes.items(), key=lambda x: (randomised(x[0]), x[0])):
        print(f'{sa:<18} {"yes" if randomised(sa) else "no":<7}  {", ".join(sorted(names))}')
    ```

```sh
python3 ../survey45.py survey-3F_monitor.pcap
```

**(Lab output, first part)**

```text
BSSID               ch type security              dBm beacons  SSID
00:22:1c:30:04:10   44 ESS  PSK                   -67     117  <hidden>
00:22:1c:30:01:11    1 ESS  SAE                   -48     117  CORP-Guest
00:22:1c:30:02:11    6 ESS  SAE                   -61     117  CORP-Guest
00:22:1c:30:03:11   36 ESS  SAE                   -57     117  CORP-Guest
00:22:1c:30:01:10    1 ESS  802.1X+802.1X-SHA256  -48     117  CORP-WiFi
00:22:1c:30:02:10    6 ESS  802.1X+802.1X-SHA256  -62     117  CORP-WiFi
b8:27:eb:5a:07:c3   11 ESS  PSK                   -40     117  CORP-WiFi
00:22:1c:30:03:10   36 ESS  802.1X+802.1X-SHA256  -57     117  CORP-WiFi
00:16:b4:71:aa:20   36 ESS  PSK                   -83     117  NEXTDOOR-5G
1a:6f:22:90:3e:01   11 IBSS open                  -71     118  PRN-SETUP-3F
```

Let's read the table.

- **The `CORP-WiFi` ESS**: four BSSIDs share the name. Three (`00:22:1c:30:0X:10`) share the same leading bytes, sit one each on channels 1, 6 and 36, and use **802.1X** (work-account authentication). Each AP also broadcasts `CORP-Guest` (SAE, i.e. WPA3-Personal) from a BSSID ending in `:11`. **Six BSSIDs = three APs.**
- **The suspicious `CORP-WiFi`**: `b8:27:eb:5a:07:c3` is completely different from the rest.
    - Its security is **PSK** (a shared password). The company `CORP-WiFi` uses 802.1X, but this AP alone wants a password. If a laptop treats it as "the same network" and tries to join, the mismatch in security can produce **a password prompt**, which matches the reports in section 1.
    - Channel 11 isn't used by any company AP.
    - Its signal is **the strongest, at -40 dBm**, meaning it's very close to the sensor (the closer dBm is to zero, the stronger).
    - Its first three bytes, `b8:27:eb` (the OUI), appear in Wireshark's manufacturer list as the **Raspberry Pi Foundation** (`tshark -G manuf | grep -i ^b8:27:eb`). It may be a fake AP built on a small single-board computer. But MAC addresses can be changed, so this is only **a clue**.
- **Hidden SSID**: `00:22:1c:30:04:10` on channel 44 sends beacons with an empty name. Section 6.5 finds the name.
- **The IBSS `PRN-SETUP-3F`**: an ad hoc (IBSS) network with no encryption. From the name, it looks like a new printer's set-up network left switched on. It's separate from this case, but an open network anyone can join inside the office is **a separate item to deal with**. The first byte of its BSSID, `1a`, is a random address with the "locally administered" bit set, which is how IBSS BSSIDs are meant to be chosen.
- **`NEXTDOOR-5G`**: weak, at -83 dBm. The neighbouring company's network, and part of the normal background.

### 6.4 [Caution] What channel hopping misses { #hopping }

Every BSSID shows about 117 beacons. Beaconing every 102.4 ms for 60 seconds should give about 586, so **only a fifth** were captured. The sensor cycled through five channels at 200 ms each, so it spent only a fifth of its time on any one channel.

```sh
tshark -r survey-3F_monitor.pcap -Y 'wlan.fc.type == 2' -T fields -e wlan_radio.channel | sort | uniq -c
tshark -r survey-3F_monitor.pcap -Y 'wlan.fc.type == 2' | head -3
```

**(Lab output)**

```text
    295 6
    7   0.299558 00:22:1c:00:00:01 → 00:23:4a:11:22:33 802.11 117 QoS Data, SN=1210, FN=0, Flags=.p....F.
    9   0.361779 00:22:1c:00:00:01 → 00:23:4a:11:22:33 802.11 161 QoS Data, SN=1211, FN=0, Flags=.p....F.
   10   0.362573 00:23:4a:11:22:33 → 00:22:1c:00:00:01 802.11 117 QoS Data, SN=0, FN=0, Flags=.p.....T
```

The laptop's data frames were also captured only while the sensor was on channel 6. **A hopping capture is good for surveying "what's out there", but it can't fully record "what happened".** If you need a particular AP's or device's conversation in full, **fix** a card on that channel; if you need several channels, use several cards.

The `p` in a data frame's `Flags` means **Protected**, i.e. encrypted. `T` is device-to-AP (To DS) and `F` is AP-to-device (From DS). The reason `00:22:1c:00:00:01` (the gateway on the wired side) appears on the arrow instead of the AP's address has to do with **the four address fields** in the 802.11 header, covered in lesson 4.6.

### 6.5 Finding the name of a hidden SSID { #hidden-ssid }

Even with the SSID hidden, a device that wants to join the network has to **ask for it by name** (a directed probe request). The AP then sends back a probe response containing the name.

```sh
tshark -r survey-3F_monitor.pcap -Y 'wlan.bssid == 00:22:1c:30:04:10 && wlan.fc.type_subtype == 0x0005' \
  -T fields -e frame.time_relative -e wlan.da -e wlan.ssid | head -3
python3 -c "print(bytes.fromhex('4641432d43435456').decode())"
```

**(Lab output)**

```text
4.818332000	00:20:67:77:00:42	4641432d43435456
10.998511000	00:20:67:77:00:42	4641432d43435456
44.807395000	00:20:67:77:00:42	4641432d43435456
FAC-CCTV
```

The hidden network's name is **`FAC-CCTV`**, revealed every time `00:20:67:77:00:42` (the facilities tablet) asked for it. **Hiding an SSID isn't a security feature.** If anything, it makes every device that remembers the network shout its name wherever it goes.

### 6.6 Probe requests: the networks a device remembers { #probes }

The second part of survey45.py's output:

**(Lab output, excerpt)**

```text
client             random?  probed for
00:20:67:77:00:42  no       FAC-CCTV
00:23:4a:11:22:33  no       CORP-WiFi, CafeFree_WiFi, Home-5G
0e:37:e4:9e:b6:24  yes      (any)
26:c4:b7:0d:0c:10  yes      (any)
3a:15:b1:ef:14:9e  yes      (any)
…
da:6d:5a:55:9c:43  yes      (any)
```

- The company laptop `00:23:4a:11:22:33` is asking by name not just for `CORP-WiFi` but also for **`Home-5G` and `CafeFree_WiFi`**. The list of networks the device has joined before (its PNL, Preferred Network List) is leaking into the air. For an investigator that's a clue to "where has this device been"; for an attacker it's bait for a fake AP using one of those names (lesson 4.7).
- The other 14 addresses all have the locally administered bit set, i.e. they're **random MACs**, and they look for any network without naming one (`(any)`). Modern phones change MAC on every scan, so these 14 **don't mean 14 devices**. In this data they come from two phones changing address on each scan.

### 6.7 Comparing monitor-mode and managed-mode captures { #monitor-vs-managed }

```sh
tshark -r laptop-wlan0_managed.pcap | head -5
```

**(Lab output)**

```text
    1   0.000000   10.10.6.44 → 10.10.1.53   DNS 81 Standard query 0xac07 A intranet.corp.example
    2   0.004000   10.10.1.53 → 10.10.6.44   DNS 118 Standard query response 0xac07 A intranet.corp.example A 10.10.1.80
    3   0.010000   10.10.6.44 → 10.10.1.80   TCP 54 40865 → 443 [SYN] Seq=0 Win=8192 Len=0
    4   0.020000   10.10.1.80 → 10.10.6.44   TCP 54 443 → 40865 [SYN, ACK] Seq=0 Ack=1 Win=8192 Len=0
    5   0.021000   10.10.6.44 → 10.10.1.80   TCP 54 40865 → 443 [ACK] Seq=1 Ack=1 Win=8192 Len=0
```

Same laptop, same period. The laptop's own capture shows DNS names, IP addresses and TCP connections; the monitor capture from the air shows only **the size, timing and MAC addresses of encrypted data frames**.

| | Managed mode (the device itself) | Monitor mode (the air) |
| --- | --- | --- |
| Scope | That device's traffic only | Every AP and device on that channel |
| Encryption | Already decrypted, so everything from IP up is visible | Data stays encrypted (can be decrypted if you have the key) |
| 802.11 management (beacons, probes, authentication, association) | Not visible | Visible |
| Radio information (channel, signal strength) | Not visible | In radiotap |
| Good for | "What did this PC send and receive?" | "What wireless is in this space, and who joined whom?" |

## 7. Interpreting it in a real investigation { #in-practice }

- **Finding the fake AP.** Follow the signal strength (-40 dBm) with a directional antenna or a handheld survey tool to narrow down where the device is. Check the wireless controller's rogue AP list and the wired switches' MAC address tables (in case the device is also plugged into the wired network). When you find it, photograph it, and decide what to preserve (memory, storage) before you power it off.
- **Scope of harm.** Treat the account of the person who "tried my work password" as exposed: reset the password and review that account's recent sign-ins. If any device joined the fake AP, its traffic may have passed through the attacker's equipment (lesson 4.7).
- **Baselines.** You can only spot the odd one out if you know what normal looks like: our APs' BSSIDs, channels, security settings and rough signal strengths. Keep regular survey results and the controller's AP list as a baseline.
- **Limits.** A 60-second hopping capture is a sample. When the fake AP appeared and who joined it have to come from controller records, laptops' wireless connection history (such as Windows' WLAN-AutoConfig event log) and captures from other times.

## 8. Updates as of 2026 { #updates-2026 }

!!! info "[Supplement] Wi-Fi 7 (802.11be) and 6 GHz"
    802.11be (Wi-Fi 7) was published in final form as IEEE 802.11be-2024 on 22 July 2025, and the Wi-Fi Alliance's certification programme began in January 2024. **MLO (Multi-Link Operation)**, which uses 2.4, 5 and 6 GHz at the same time, is mandatory for certification, so one device's traffic can be split across several bands and channels. A sensor listening to a single channel may see only part of a conversation. The 6 GHz band allows **only WPA3 or Enhanced Open (OWE)**, with **Protected Management Frames (PMF) required**: no open networks and no WPA2. Wi-Fi 7 networks additionally require beacon protection and GCMP-256. That makes attacks that forge management frames harder, but it also reduces what an analyst can see (lessons 4.6 and 4.7).

!!! info "[Supplement] MAC address randomisation"
    Modern phones and laptops use random MAC addresses when scanning, and per-network "private addresses" are often switched on by default too. Apple states that its devices use a random MAC for scans while not associated, change it for every probe request, and from iOS 16.1 and macOS 13.1 also **randomise sequence numbers** whenever the MAC changes. So the old approach of "counting or tracking devices by the MACs in probe requests" doesn't work well any more. On the other hand, directed probes that name networks, like the laptop's in this lab, and company devices with randomisation switched off still give a lot away.

!!! info "[Changed] Capture gear"
    AirPcap's discontinuation (sales ended in 2018) and the deprecation of the macOS `airport` command (warning from 14.4) are covered in section 5.3. Npcap's 802.11 support on Windows and the Wireless Diagnostics app on macOS fill those gaps.

## 9. Summary { #summary }

- Wireless is **a medium that spreads**, so eavesdropping is completely passive, undetectable and possible from outside the building. That's what makes it a weak link for attackers.
- A card has four modes: master (AP), managed (client), ad hoc (IBSS) and monitor (RFMON). **A managed-mode capture looks like Ethernet** and shows only your own traffic; **a monitor-mode capture shows every 802.11 frame on that channel**, with radiotap information.
- An SSID is just a name, not proof. A BSSID is the MAC address of an AP's radio, and one AP can use several. Several APs with the same SSID form an ESS; an IBSS is an ad hoc network without an AP.
- Monitor mode depends on driver support: `iw` and `airmon-ng` on Linux, Npcap's 802.11 support on Windows, the Wireless Diagnostics app on macOS. **[Changed]** AirPcap is discontinued and `airport` is deprecated.
- Wireless controller records (rogue APs, client joins and movement, signal) give you weeks of history, so collect them centrally.
- From the lab: an AP with the same SSID but **different security, channel, OUI and signal strength** is a fake AP candidate; hidden SSIDs are revealed by directed probes and their responses; probe requests leak a device's PNL; random MACs aren't a device count.
- [Caution] A channel-hopping capture is a sample. Here only about a fifth of beacons and data were captured.

## Review questions { #review }

**Question 1. (Modes)** A colleague ran Wireshark on their laptop for 30 minutes while connected to the work Wi-Fi. There are no beacons and no one else's frames, only their own PC's IP traffic. Why? What would they need to do to see the surrounding wireless?

??? success "Answer and explanation"
    The card was in **managed mode**. In managed mode the card converts 802.11 frames to Ethernet and shows only the device's own, already-decrypted traffic. To see nearby beacons, probes and other devices' frames, they need a card and driver that support **monitor mode**, switched into it (`iw dev … set type monitor` on Linux, Wireshark's Monitor Mode checkbox, `dumpcap -I` and so on) and tuned to the channel they want. And before that, they should confirm the capture is within an authorised scope.

**Question 2. (Counting BSSIDs)** The survey table shows 12 BSSIDs in total for `CORP-WiFi` and `CORP-Guest`. Can the report say "there are 12 company APs on the third floor"?

??? success "Answer and explanation"
    No. One AP commonly uses a separate BSSID per SSID and per band (2.4/5/6 GHz). In this lab, six BSSIDs were three APs (differing only in a final `:10` or `:11`). Group them by common address prefix, channel and signal strength, and most reliably, check against the wireless controller's AP list.

**Question 3. (Fake AP)** Give four reasons for judging that one `CORP-WiFi` BSSID was suspicious. Which is the most reliable and which the weakest?

??? success "Answer and explanation"
    (1) Its security was PSK (the company network uses 802.1X); (2) it was on channel 11, which no company AP uses; (3) its address was nothing like the others (OUI belongs to the Raspberry Pi Foundation); (4) it had the strongest signal (-40 dBm), suggesting it was close to the sensor. The most reliable is (1): it directly contradicts the company's configuration and matches the "asks for a password" symptom in section 1. The weakest is (3): MAC addresses can be changed in software, so the OUI is only a clue. Signal strength also varies with the sensor's position and walls, so use it to narrow down location and treat it as supporting evidence only.

**Question 4. (Hidden SSID)** The facilities team says "the CCTV network's SSID is hidden, so it can't be seen from outside". What does this lab tell you?

??? success "Answer and explanation"
    Even hidden, the network's name came out (`FAC-CCTV`) because the device that uses it (the tablet) sent probe requests naming it and the AP replied with probe responses containing the name. That tablet may also shout the name wherever it goes outside the office. Hiding an SSID isn't a security feature; recommend protecting the network with strong authentication such as WPA3 and network segmentation rather than relying on hiding.

**Question 5. (Probes and random MACs)** Probe requests show 16 different MAC addresses. Can you say "there were 16 devices nearby"?

??? success "Answer and explanation"
    No. Fourteen of the 16 have the locally administered bit set in the first byte, i.e. they're **random MACs**, and modern devices make a new one on every scan. In this data they came from two phones. Only non-randomised addresses (the company laptop, the facilities tablet) can be counted as one device each; for the rest you need other evidence, such as the controller's connection records.

**Question 6. (Hopping)** You want to capture from the air what one employee's laptop exchanged after joining the fake AP. Will a sensor cycling through five channels, as here, do the job?

??? success "Answer and explanation"
    Not adequately. In this lab the hopping sensor spent a fifth of its time on each channel, so it caught only about a fifth of beacons and data. To record the conversation in full, **fix** a card on the fake AP's channel (11), and use a second card for hopping if you also want to keep surveying. And even on a PSK network the data is encrypted, so to see the content you'd need the password plus the four-way handshake at the start of the connection (lessons 4.6 and 4.7).

## References { #references }

- Tools used in the working environment: Python 3.13, scapy 2.8.0, tshark and capinfos 4.2.2. Output obtained on the afternoon of 12 December 2026 (KST). With no wireless card available, the monitor-mode set-up commands weren't run.
- Riverbed, [AirPcap NX, Classic, TX End of Availability](https://support.riverbed.com/content/support/eos_eoa/steelcentral-cascade-opnet/AirPcap-NX_Classic-TX.html). Checked 12 December 2026.
- Npcap, [Npcap Users' Guide](https://npcap.com/guide/npcap-users-guide.html) (802.11 support and monitor mode). Checked 12 December 2026.
- Apple Developer Forums, [airport -z no longer functions in 14.4](https://developer.apple.com/forums/thread/748397) (the `airport` deprecation warning). Checked 12 December 2026.
- Apple, [Wi-Fi privacy](https://support.apple.com/guide/security/secb9cb3140c) (Platform Security Guide, MAC randomisation). Checked 12 December 2026.
- Wikipedia, [IEEE 802.11be-2024](https://en.wikipedia.org/wiki/IEEE_802.11be-2024) (publication date, MLO). Checked 12 December 2026.
- Cisco, [Migrate to Wi-Fi 7 and 6 GHz](https://www.cisco.com/c/en/us/support/docs/wireless/catalyst-9800-series-wireless-controllers/223061-migrate-to-wi-fi-7-and-6ghz.pdf) (security requirements for 6 GHz and Wi-Fi 7). Checked 12 December 2026.
- In this series: [lesson 1.11](../part-1/network-evidence-acquisition.md) (capture points and equipment), [lesson 4.3](networkminer-caploader.md) (pitfalls of guessing manufacturers from MAC addresses), and the next lessons, 4.6 (802.11 frames) and 4.7 (wireless attacks).

!!! note "About this page"
    A personal study note rewritten from a range of learning materials. The lab capture was generated with the scripts on this page, and the analysis output was produced first-hand in this environment. The case, network names and addresses are hypothetical.
