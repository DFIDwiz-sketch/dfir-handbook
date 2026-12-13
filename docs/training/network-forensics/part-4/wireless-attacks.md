---
title: "4.7 — Wireless attacks and their traces: deauthentication, rogue APs, key reinstallation and detection"
tags:
  - training
  - network-forensics
  - wireless
  - "802.11"
---

# 4.7 — Wireless attacks and their traces: deauthentication, rogue APs, key reinstallation and detection { #wireless-attacks }

!!! abstract "What this lesson covers"
    - The landscape of wireless attacks: **offline attacks** (RFMON collection only) versus **online attacks** (the attacker transmits)
    - **Offline WPA2-PSK passphrase guessing**: the values that travel in clear text on the air, and the one thing the attacker lacks (the PSK)
    - **Deauthentication attacks**: knocking stations off with forged management frames, and provoking reconnects to harvest handshakes
    - **KRACK** (key reinstallation), **RTS/CTS and RF denial of service**, and the **rogue AP (Evil Twin)**
    - How to **detect** these in a capture: a spike in deauthentication, a signal and sequence-number mismatch in frames that impersonate an AP, beacon gaps, and long CTS reservations
    - Lab: in a 4-minute capture of channel 6 where the WIDS raised an alert, find the deauthentication attack and the CTS flood, and tell protected frames from forged ones (run first-hand)
    - [Caution] An investigator using the same techniques (deauthentication and so on) on a live network invites disruption and legal trouble

!!! note "Lab environment and conventions"
    As in lessons 4.5 and 4.6, this working environment has **no wireless card**. The lab capture was built from 802.11 frames (with radiotap headers) generated with Python 3.13 and scapy 2.8.0, and analysed with tshark and capinfos 4.2.2. **(Lab output)** was produced on the afternoon of 13 December 2026 (KST). The case is **(hypothetical)**; names and addresses are all made up. This lesson takes the point of view of **detecting and interpreting** attacks, so it covers the traces an attack leaves in a capture, not how to run attack tools.

## 1. The situation: the WIDS fired { #situation }

**(Hypothetical case)** At midday on 18 November, while wrapping up the rogue AP case from lessons 4.5 and 4.6, the corporate wireless controller's WIDS (wireless intrusion detection) raised a **"spike in deauthentication frames"** alert. The location was the third floor, near the legitimate channel 6 AP `ap-3f-02` (`00:22:1c:30:02:10`, serving both `CORP-WiFi` and `CORP-Guest`). The controller's monitor radio saved channel 6 for **4 minutes** (12:05:00 to 12:09:00 KST) at that moment.

In this lesson we learn the kinds of wireless attack, then work out from this capture **which attack happened when, and how to tell it from normal behaviour**. Having found the rogue AP in 4.5 and read and decrypted frames in 4.6, this time we look at **the traces of the attack itself**.

## 2. The landscape of wireless attacks { #landscape }

Splitting attacks along two axes makes a capture easier to read.

- An **offline attack** only **listens**. The attacker receives in monitor mode and sends nothing, so it can't be detected electronically (lesson 4.6, section 7.1, "keep it and decrypt later"). Passphrase guessing is the classic example.
- An **online attack** means the attacker **transmits**: forging frames or disrupting the air. It leaves traces on the air, so a capture and a WIDS can detect it.

Along those axes, the main attacks line up like this.

| Attack | Nature | Trace in the capture |
| --- | --- | --- |
| WPA2-PSK passphrase guessing | Offline (one handshake is enough) | The attack itself leaves none; just the 4-way handshake it needs |
| Deauthentication / disassociation attack | Online | A spike of forged deauthentication and disassociation frames |
| Provoked reconnect to harvest a handshake | Online + offline | Reconnects and handshakes crowding in right after a deauthentication |
| KRACK (key reinstallation) | Online | Retransmitted handshake messages; the PN going backwards under the same key |
| RF / RTS-CTS denial of service | Online | All traffic stops; a flood of forged CTS; abnormal channel changes |
| Rogue AP (Evil Twin) | Online | A new BSSID for the same SSID, a strong signal, a different OUI (lesson 4.5) |

**How a wireless attack usually unfolds.** Real attacks tend to follow this order. (1) **Quiet reconnaissance** in monitor mode for days or weeks (SSIDs, security modes, how many devices and when they're active). This stage can't be detected. (2) On a PSK network, offline guessing against handshakes already collected, or deauthentication to provoke a reconnect and get a fresh one. (3) With the PSK in hand, either **join the network and carry on from inside**, or, to go after users, stand up a **rogue AP** and intercept their traffic. An investigation works back along the same path, using WIDS and controller records and the normal patterns (baselines).

**An attack on wireless isn't the same as an attack that merely uses wireless.** If an attacker joined the network legitimately and then attacked a web server, that part is investigated exactly as on a wired network (logs, flows, packets). The methods in this lesson matter when the attack exploits **weaknesses in 802.11 itself**: forged deauthentication, rogue APs, key reinstallation and so on.

## 3. Offline WPA2-PSK passphrase guessing { #offline-psk }

WPA2's cryptography itself (CCMP) is currently considered mathematically secure, so attackers go after **the values used to build the per-station session key (PTK)**. As we saw in lesson 4.6, section 7.2, the PTK comes from:

- the network SSID
- the station's MAC address
- the AP's MAC address
- the random number the station sends (SNonce)
- the random number the AP sends (ANonce)

All five of these travel on the air **in clear text**: the SSID in beacons and probes, the two MAC addresses in the header of every frame, and the two nonces in the 4-way handshake (EAPOL). As far as 802.11 is concerned EAPOL frames are **data frames**, not management frames, but they aren't encrypted (lesson 4.6, section 8.2). The only thing the attacker lacks is the **PSK (the passphrase)** chosen by the administrator. So the attack is: capture one 4-way handshake, and for each candidate passphrase derive PMK → PTK → KCK and check **whether the MIC in M2 matches**. If it does, that's the passphrase. verify46.py in lesson 4.6, section 8.7, did exactly that check (for a single candidate); a dictionary tool just repeats it for millions of candidates.

!!! note "Why we don't run guessing in this lesson"
    This lab's `CORP-WiFi` is an **802.1X (enterprise)** network. Unlike a PSK network, its PMK doesn't come from a passphrase; the authentication server hands down a fresh one per session, so a dictionary attack to recover "the passphrase" doesn't apply. So this lesson focuses not on running guessing but on **how an attacker gathers the material (the handshake) for guessing**, and on seeing its traces. The guessing procedure and MIC check for a PSK network were already run first-hand in lesson 4.6, section 8.7.

!!! tip "[Supplement] The PMKID attack and hashcat 22000"
    Without waiting for a handshake, many APs put a **PMKID in the first message (M1)**. The PMKID is built from the PMK and the two MACs, so an attacker who merely attempts to connect to the AP can obtain it and guess the passphrase offline (no client needs to be associated). Current tools use hcxdumptool to capture, hcxpcapngtool to convert, and hashcat's **hash mode 22000** (which combines PMKID and EAPOL in a single line) to guess. The old modes 2500/16800 and the `.hccapx` format are deprecated. For an investigator, whether a capture's reassociation requests **contain a PMKID** is a clue to whether an attacker had material to work with.

## 4. Deauthentication attacks { #deauth }

Deauthentication and disassociation frames are **management frames**, so unless 802.11w (PMF) is in use they are **neither encrypted nor authenticated** (lesson 4.6, section 3.1). So an attacker can **forge** these frames to control how a station behaves.

- **Targeting one station**: forge the frame with the BSSID (the AP) as the source and the victim station as the destination. The victim's wireless driver takes it at face value and removes itself from the network.
- **Targeting the whole BSS**: set the destination to broadcast (`ff:ff:ff:ff:ff:ff`) so every station in range receives it.

A station that's knocked off tries to rejoin, but if the attacker keeps sending, it **never stays connected for any meaningful length of time**. It's simple to carry out yet damaging. The 802.11 standard gives no way to authenticate these frames, but a **WIDS sees the abnormal spike and raises an alert** — which is what fired in this case.

Attackers also use deauthentication as **a collection tool rather than destruction**. An attacker too impatient to wait for a handshake to happen naturally in a quiet environment knocks a station off deliberately so it **reconnects immediately (a fresh 4-way handshake)**, then captures that handshake for offline guessing (section 3).

## 5. KRACK: the key reinstallation attack { #krack }

Disclosed in 2017, KRACK is an online attack on the WPA2 **implementation**. It makes a station retransmit handshake messages so it **reinstalls a key it has already used**, which **resets the nonce**. When a nonce is reused, the same keystream encrypts two things, so some traffic can be decrypted or forged. At the time, almost every AP and station was affected.

The trace in a capture is **abnormal retransmission of handshake messages (especially M3)** followed by **the PN (packet number) going backwards or repeating under the same key** (in lesson 4.6, section 8.7, we noted the PN goes up by one per transmitter). Most devices are patched, but it's still worth checking in an environment where old gear lingers.

## 6. RTS/CTS and RF denial of service { #dos }

**Jamming the air itself** covers a frequency band (such as 2.4 GHz) with noise and blocks all 802.11 traffic in it. Transmitting on an unlicensed frequency or jamming is **illegal in most countries**, though. RF interference is sometimes **not deliberate**: there's a real case where hundreds of games consoles sharing 2.4 GHz broke the office Wi-Fi.

There's also a protocol-level denial of service that abuses the **CTS** from CSMA/CA (lesson 4.6, section 4). Before sending, a station announces with an RTS that it "wants this much time", and on receiving a CTS it owns the channel for that time. Other stations that **see** the CTS stay quiet meanwhile. If an attacker **forges CTS frames with a long reservation time and pours them in**, the stations that receive them wait out that time (assuming they missed the original RTS — one that never existed). Flooded without pause, the channel effectively stops.

A denial of service is usually easy to spot once it succeeds: nobody can use the network, complaints follow, and the affected area clusters in one place, narrowing the investigation. Wireless platforms **change channel automatically** when quality drops, and that change is logged. A sudden rise in channel changes can mean the architecture is under attack and coping, so watch those logs.

## 7. The rogue AP (Evil Twin) { #evil-twin }

A rogue AP mimics an SSID the victim trusts. The victim sees the familiar name and joins, but the BSSID is the attacker's. To make victims join, the attacker uses **a very strong signal** (an amplified antenna). Once joined, the attacker becomes the victim's **upstream infrastructure**, collecting credentials and intercepting traffic. The case in lessons 4.5 and 4.6 was exactly this kind.

Building a rogue AP needs no special kit. Penetration-testing toolkits (the Social-Engineer Toolkit, for example) turn a laptop into a **soft AP** in minutes, complete with credential harvesting. Attackers sometimes add high-power USB adapters or amplifiers to boost the signal, but transmitting above the permitted power is **against radio-communications law** in most countries. If you find such equipment during an investigation, record its power settings and antenna too.

A rogue AP is **nearly impossible to prevent**: anyone can place a device that acts like an AP, and management frames aren't authenticated. Instead, investigators keep a **list of trusted BSSIDs** (the legitimate APs that serve your SSIDs) and a **list of the SSIDs normal for each location** as a baseline. Suspect a rogue AP when a new BSSID advertises one of your SSIDs, or when a swarm of new network names suddenly appears (a device impersonating SSIDs en masse). Devices like the Wi-Fi Pineapple listen for stations' probe requests and **create networks with those names on demand** to draw in more victims (which ties back to the PNL that probes leak, lesson 4.5, section 6.6).

## 8. Lab: reading the WIDS alert capture { #lab }

### 8.1 Lab data { #lab-data }

??? note "How the lab data is made up (answers)"
    - Legitimate AP `ap-3f-02`: `CORP-WiFi` (802.1X, PMF capable) `00:22:1c:30:02:10`, `CORP-Guest` (SAE, PMF required) `00:22:1c:30:02:11`, channel 6, signal around -52 dBm
    - Stations: V1 `00:23:4a:11:22:33`, V2 `00:23:4a:55:66:77` (CORP-WiFi), V3 `00:23:4a:77:88:99` (CORP-WiFi), phone G1 `5e:9a:31:c2:07:4d` (randomised MAC, CORP-Guest)
    - +35 s: G1 leaves **normally** (a PMF-protected disassociation); it comes back with SAE at +80 s
    - +72 s and +100 s: the attacker forges deauthentication at V1 and V2 (both directions, very strong at -36 dBm). V1 and V2 reconnect straight after (a 4-way handshake)
    - +128 to +150 s: relentless deauthentication. V1 and V2 can't reconnect and only keep probing
    - +160 s: 16 broadcast deauthentication frames. V3, which uses PMF, ignores them
    - +200 to +204 s: a flood of forged CTS (reservation 32,767 µs). The channel stops for 4 seconds

??? example "mk47.py (builds the lab capture; needs scapy)"
    ```python
    #!/usr/bin/env python3
    """mk47.py (lab 4.7, hypothetical case): 4 minutes of channel 6 saved by the wireless controller's
    monitor radio when its WIDS raised a deauthentication alert. ap-3f-02 serves CORP-WiFi (802.1X, PMF capable)
    and CORP-Guest (SAE, PMF required). Someone forges deauthentication frames and later floods CTS.
    Usage: python3 mk47.py OUTDIR   (needs scapy)"""
    import sys, os, random, struct
    from scapy.all import (RadioTap, Dot11, Dot11Beacon, Dot11ProbeReq, Dot11ProbeResp, Dot11Auth, Dot11ReassoReq,
                           Dot11AssoResp, Dot11Deauth, Dot11Elt, Dot11EltRates, Dot11EltDSSSet, Dot11EltRSN,
                           AKMSuite, RSNCipherSuite, PcapWriter)

    random.seed(47)
    OUT = sys.argv[1]
    os.makedirs(OUT, exist_ok=True)
    T0 = 1794971100.0                       # 2026-11-18 03:05:00 UTC = 12:05:00 KST
    DUR = 240
    CH, FREQ = 6, 2437
    APW, APG = '00:22:1c:30:02:10', '00:22:1c:30:02:11'      # ap-3f-02: CORP-WiFi, CORP-Guest
    V1, V2, V3 = '00:23:4a:11:22:33', '00:23:4a:55:66:77', '00:23:4a:77:88:99'
    G1 = '5e:9a:31:c2:07:4d'                                   # phone with a randomised MAC on CORP-Guest
    SIG = {APW: -52, APG: -52, V1: -63, V2: -67, V3: -60, G1: -70}
    ATT = -36                                                  # every forged frame arrives this strong
    TSF0 = 3563291000000                                       # ap-3f-02 radio up ~41 days
    mac = lambda m: bytes.fromhex(m.replace(':', ''))
    pkts = []

    def emit(t, frame, dbm, seq_of=None):
        p = RadioTap(present='Flags+Rate+Channel+dBm_AntSignal', Flags=0, Rate=12, ChannelFrequency=FREQ,
                     ChannelFlags=0x00a0, dBm_AntSignal=dbm + random.randint(-2, 2)) / frame
        p.time = t
        pkts.append((p, seq_of))

    SEQ0 = {}
    def sc(m):
        """Sequence numbers are filled in after sorting by time, so each radio counts up in time order."""
        SEQ0.setdefault(m, random.randint(0, 4000))
        return 0

    def ack(t, ra, rssi=-55):
        emit(t + 0.00005, Dot11(type=1, subtype=13, addr1=ra, ID=0), rssi)

    def rsn(akm, pmkid=None):
        mfp = 0x00c0 if 8 in akm else (0x0080 if 5 in akm else 0)
        e = Dot11EltRSN(group_cipher_suite=RSNCipherSuite(cipher=4), nb_pairwise_cipher_suites=1,
                        pairwise_cipher_suites=[RSNCipherSuite(cipher=4)], nb_akm_suites=len(akm),
                        akm_suites=[AKMSuite(suite=a) for a in akm], mfp_capable=1 if mfp else 0,
                        mfp_required=1 if mfp == 0x00c0 else 0)
        if pmkid:                                          # station side: one AKM, no PMF, cached PMKID
            body = bytes.fromhex('0100000fac040100000fac040100000fac010000') + b'\x01\x00' + pmkid
            return Dot11Elt(ID=48, info=body)
        return e
    RATES = [0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24]
    def ies(ssid, akm):
        return Dot11Elt(ID='SSID', info=ssid) / Dot11EltRates(rates=RATES) / Dot11EltDSSSet(channel=CH) / rsn(akm)
    BSS = {APW: (b'CORP-WiFi', [1, 5]), APG: (b'CORP-Guest', [8])}

    pn = {}
    def qos_data(t, sta, bssid, up, size):
        """Encrypted QoS data between a station and its AP (contents are random: we have no keys for this network)."""
        tx, rx = (sta, bssid) if up else (bssid, sta)
        a1, a2, a3 = (bssid, sta, bssid) if up else (sta, bssid, bssid)
        pn[(tx, rx)] = pn.get((tx, rx), 0) + 1
        p = pn[(tx, rx)].to_bytes(6, 'big')
        ds = 0x01 if up else 0x02
        hdr = bytes([0x88, ds | 0x40]) + struct.pack('<H', 44) + mac(a1) + mac(a2) + mac(a3) + struct.pack('<H', sc(tx)) + b'\x00\x00'
        ccmp = bytes([p[5], p[4], 0, 0x20, p[3], p[2], p[1], p[0]])
        emit(t, Dot11(hdr) / (ccmp + random.randbytes(size + 8)), SIG[tx], tx)
        ack(t, tx, SIG[rx])

    def mgmt(t, sub, a1, a2, a3, body, dbm):
        emit(t, Dot11(type=0, subtype=sub, addr1=a1, addr2=a2, addr3=a3, SC=sc(a2)) / body, dbm, a2)
        if a1 != 'ff:ff:ff:ff:ff:ff':
            ack(t, a2, -55)

    def protected_mgmt(t, sub, a1, a2, a3):
        """A PMF-protected unicast management frame (e.g. disassociation): body is CCMP-encrypted."""
        pn[(a2, a1)] = pn.get((a2, a1), 0) + 1
        p = pn[(a2, a1)].to_bytes(6, 'big')
        hdr = bytes([sub << 4, 0x40]) + struct.pack('<H', 44) + mac(a1) + mac(a2) + mac(a3) + struct.pack('<H', sc(a2))
        emit(t, Dot11(hdr) / (bytes([p[5], p[4], 0, 0x20, p[3], p[2], p[1], p[0]]) + random.randbytes(2 + 8)), SIG[a2], a2)
        ack(t, a2, -55)

    def eapol_key(t, src, dst, ds, info):
        """A 4-way handshake message whose nonces and MIC we can't know (802.1X keys): random values."""
        body = struct.pack('!BHHQ', 2, info, 16, 1) + random.randbytes(32) + bytes(16 + 8 + 8)
        mic = random.randbytes(16) if info & 0x0100 else bytes(16)
        kd = random.randbytes(56) if info & 0x1000 else b''
        body += mic + struct.pack('!H', len(kd)) + kd
        eap = struct.pack('!BBH', 2, 3, len(body)) + body
        a1, a2, a3 = (APW, src, APW) if ds == 1 else (dst, APW, APW)
        hdr = bytes([0x08, ds]) + struct.pack('<H', 44) + mac(a1) + mac(a2) + mac(a3) + struct.pack('<H', sc(a2))
        emit(t, Dot11(hdr) / (b'\xaa\xaa\x03\x00\x00\x00\x88\x8e' + eap), SIG[a2], a2)
        ack(t, a2, -55)

    def rejoin(t, sta):
        """Directed probe, open auth, reassociation with a cached PMKID (no EAP), 4-way handshake."""
        ssid, akm = BSS[APW]
        mgmt(t, 4, APW, sta, APW, Dot11ProbeReq() / Dot11Elt(ID='SSID', info=ssid) / Dot11EltRates(rates=RATES[:4]), SIG[sta])
        mgmt(t + 0.002, 5, sta, APW, APW, Dot11ProbeResp(timestamp=TSF0 + int((t - T0) * 1e6), beacon_interval=100,
                                                         cap='ESS+privacy') / ies(ssid, akm), SIG[APW])
        mgmt(t + 0.010, 11, APW, sta, APW, Dot11Auth(algo=0, seqnum=1, status=0), SIG[sta])
        mgmt(t + 0.012, 11, sta, APW, APW, Dot11Auth(algo=0, seqnum=2, status=0), SIG[APW])
        mgmt(t + 0.020, 2, APW, sta, APW, Dot11ReassoReq(cap='ESS+privacy', listen_interval=10, current_AP=APW) /
             Dot11Elt(ID='SSID', info=ssid) / Dot11EltRates(rates=RATES[:4]) / rsn([1], PMKID[sta]), SIG[sta])
        mgmt(t + 0.023, 3, sta, APW, APW, Dot11AssoResp(cap='ESS+privacy', status=0, AID=AID[sta]) /
             Dot11EltRates(rates=RATES[:4]), SIG[APW])
        for i, (info, ds) in enumerate([(0x008a, 2), (0x010a, 1), (0x13ca, 2), (0x030a, 1)]):
            eapol_key(t + 0.030 + 0.004 * i, sta if ds == 1 else APW, APW if ds == 1 else sta, ds, info)
        return t + 0.05

    PMKID = {s: random.randbytes(16) for s in (V1, V2)}
    AID = {V1: 3, V2: 5, V3: 7, G1: 2}

    # ---------- schedule ----------
    FLOOD_CTS = (T0 + 200.0, T0 + 204.0)                       # nobody (not even the AP) transmits during the CTS flood
    quiet = lambda t: FLOOD_CTS[0] - 0.003 <= t <= FLOOD_CTS[1] + 0.03
    for bssid in (APW, APG):                                   # beacons (102.4 ms), suppressed while the medium is reserved
        t = T0 + (0.0 if bssid == APW else 0.0031)
        while t < T0 + DUR:
            if not quiet(t):
                ssid, akm = BSS[bssid]
                mgmt(t, 8, 'ff:ff:ff:ff:ff:ff', bssid, bssid, Dot11Beacon(timestamp=TSF0 + int((t - T0) * 1e6),
                     beacon_interval=100, cap='ESS+privacy') / ies(ssid, akm), SIG[bssid])
            t += 0.1024

    # when each station is on the channel (start, end) and talking
    online = {V1: [(0, 72.0), (72.95, 100.0), (101.15, 128.0)], V2: [(0, 72.02), (73.40, 100.02), (101.60, 128.02)],
              V3: [(0, DUR)], G1: [(0, 35.0), (81.0, DUR)]}
    for sta, spans in online.items():
        bssid = APG if sta == G1 else APW
        for a, b in spans:
            t = T0 + a + random.uniform(0.05, 0.4)
            while t < T0 + b:
                if not quiet(t):
                    up = random.random() < 0.45
                    qos_data(t, sta, bssid, up, random.choice([60, 90, 120, 400, 1200, 1400]))
                    if not up and random.random() < 0.5:
                        qos_data(t + 0.0008, sta, bssid, True, 40)
                t += random.expovariate(1 / (0.6 if sta != G1 else 2.5))

    # legitimate baseline: the phone leaves (PMF-protected disassociation), comes back with SAE
    protected_mgmt(T0 + 35.0, 10, APG, G1, APG)
    t = T0 + 80.2
    ssid, akm = BSS[APG]
    mgmt(t, 4, APG, G1, APG, Dot11ProbeReq() / Dot11Elt(ID='SSID', info=ssid) / Dot11EltRates(rates=RATES[:4]), SIG[G1])
    mgmt(t + 0.002, 5, G1, APG, APG, Dot11ProbeResp(timestamp=TSF0 + int(80.2e6), beacon_interval=100, cap='ESS+privacy') / ies(ssid, akm), SIG[APG])
    sae_commit = lambda: struct.pack('<H', 19) + random.randbytes(32) + random.randbytes(64)
    mgmt(t + 0.010, 11, APG, G1, APG, Dot11Auth(algo=3, seqnum=1, status=0) / sae_commit(), SIG[G1])
    mgmt(t + 0.016, 11, G1, APG, APG, Dot11Auth(algo=3, seqnum=1, status=0) / sae_commit(), SIG[APG])
    mgmt(t + 0.020, 11, APG, G1, APG, Dot11Auth(algo=3, seqnum=2, status=0) / (struct.pack('<H', 1) + random.randbytes(32)), SIG[G1])
    mgmt(t + 0.022, 11, G1, APG, APG, Dot11Auth(algo=3, seqnum=2, status=0) / (struct.pack('<H', 1) + random.randbytes(32)), SIG[APG])

    # the attack: forged deauthentication in both directions, one counter for every forged frame
    fseq = 0
    def deauth_burst(t, targets, n=32, reason=7):
        global fseq
        for i in range(n):
            for sta in targets:
                for a1, a2 in ((sta, APW), (APW, sta)):        # "AP -> station" and "station -> AP"
                    emit(t, Dot11(type=0, subtype=12, addr1=a1, addr2=a2, addr3=APW, SC=fseq << 4) / Dot11Deauth(reason=reason), ATT)
                    fseq = (fseq + 1) % 4096
                    t += 0.0021
        return t

    deauth_burst(T0 + 72.0, [V1, V2])
    rejoin(T0 + 72.90, V1); rejoin(T0 + 73.35, V2)
    deauth_burst(T0 + 100.0, [V1, V2])
    rejoin(T0 + 101.10, V1); rejoin(T0 + 101.55, V2)
    t = T0 + 128.0
    while t < T0 + 150.0:                                      # 22 seconds of continuous deauthentication
        t = deauth_burst(t, [V1, V2], n=2) + 0.18
    for k, sta in enumerate((V1, V2)):                         # they keep looking for CORP-WiFi, but never get to associate
        for j in range(4):
            tp = T0 + 129.3 + 5.1 * j + 0.7 * k
            mgmt(tp, 4, 'ff:ff:ff:ff:ff:ff', sta, 'ff:ff:ff:ff:ff:ff', Dot11ProbeReq() / Dot11Elt(ID='SSID', info=b'CORP-WiFi') /
                 Dot11EltRates(rates=RATES[:4]), SIG[sta])
            mgmt(tp + 0.003, 5, sta, APW, APW, Dot11ProbeResp(timestamp=TSF0 + int((tp - T0) * 1e6), beacon_interval=100,
                 cap='ESS+privacy') / ies(*BSS[APW]), SIG[APW])
    t = T0 + 160.0                                             # broadcast deauthentication: V3 (PMF) ignores it
    for i in range(16):
        emit(t, Dot11(type=0, subtype=12, addr1='ff:ff:ff:ff:ff:ff', addr2=APW, addr3=APW, SC=fseq << 4) / Dot11Deauth(reason=7), ATT)
        fseq = (fseq + 1) % 4096
        t += 0.0102

    # CTS flood: each CTS reserves the medium for 32,767 microseconds
    t = FLOOD_CTS[0]
    while t < FLOOD_CTS[1]:
        emit(t, Dot11(type=1, subtype=12, addr1='02:6b:91:4e:a0:17', ID=32767), ATT)
        t += 0.0300

    pkts.sort(key=lambda x: x[0].time)
    seqs = dict(SEQ0)
    w = PcapWriter(OUT + '/ap-3f-02_ch6_wids.pcap', linktype=127, sync=True)
    for p, who in pkts:
        if who:                                                # genuine frames: the radio's own counter
            seqs[who] = (seqs[who] + 1) % 4096
            p[Dot11].SC = seqs[who] << 4
        w.write(p)
    w.close()
    print(len(pkts), 'frames')
    ```

??? example "det47.py (simple WIDS-style checks, using tshark)"
    ```python
    #!/usr/bin/env python3
    """det47.py (lab 4.7): simple WIDS-style checks on a monitor-mode capture, using tshark for parsing.
      1) deauthentication / disassociation per 10 s, by transmitter -> receiver and reason, protected or not
      2) for management frames that claim to come from an AP: does the sequence number and signal match its beacons?
      3) when each station was last heard transmitting
      4) gaps in each AP's beacons, and CTS frames that reserve the medium for a long time
    Usage: python3 det47.py CAPTURE"""
    import sys, subprocess, statistics
    from collections import Counter, defaultdict

    F = ['frame.time_epoch', 'wlan.fc.type_subtype', 'wlan.ta', 'wlan.ra', 'wlan.seq', 'radiotap.dbm_antsignal',
         'wlan.fixed.reason_code', 'wlan.fc.protected', 'wlan.duration']
    cmd = ['tshark', '-r', sys.argv[1], '-T', 'fields', '-E', 'occurrence=f'] + sum([['-e', f] for f in F], [])
    rows = [dict(zip(F, l.split('\t'))) for l in subprocess.run(cmd, capture_output=True, text=True).stdout.splitlines()]
    t0 = float(rows[0]['frame.time_epoch'])
    st = lambda r: int(r['wlan.fc.type_subtype'], 16)
    rel = lambda r: float(r['frame.time_epoch']) - t0

    print('== 1) deauth (0x0c) / disassoc (0x0a) per 10 s')
    bins = Counter()
    for r in rows:
        if st(r) in (0x0a, 0x0c):
            prot = 'protected' if r['wlan.fc.protected'] in ('1', 'True') else 'clear'
            bins[(int(rel(r)) // 10 * 10, hex(st(r)), r['wlan.ta'], r['wlan.ra'], r['wlan.fixed.reason_code'] or '-', prot)] += 1
    for k, n in sorted(bins.items()):
        print(f'+{k[0]:>3}s {k[1]:5} {k[2]} -> {k[3]}  reason {k[4]:6} {k[5]:9} x{n}')

    print('\n== 2) frames claiming to be from an AP vs that AP\'s beacons')
    beacons = defaultdict(list)
    for r in rows:
        if st(r) == 0x08:
            beacons[r['wlan.ta']].append(r)
    for ap, bl in beacons.items():
        med = statistics.median(int(r['radiotap.dbm_antsignal']) for r in bl)
        seqs = [(float(r['frame.time_epoch']), int(r['wlan.seq'])) for r in bl]
        odd = Counter()
        for r in rows:
            if r['wlan.ta'] != ap or st(r) not in (0x0a, 0x0c):
                continue
            t = float(r['frame.time_epoch'])
            near = min(seqs, key=lambda s: abs(s[0] - t))[1]          # SN of the nearest beacon from the same radio
            gap = (int(r['wlan.seq']) - near) % 4096
            sig = int(r['radiotap.dbm_antsignal'])
            odd[('SN far from beacons' if 50 < gap < 4046 else 'SN fits', 'signal off' if abs(sig - med) > 8 else 'signal fits')] += 1
        if odd:
            print(f'{ap}: beacon signal median {med} dBm, beacon SN ~{seqs[len(seqs)//2][1]}')
            for k, n in odd.items():
                print(f'   deauth/disassoc "from" this AP: {k[0]:20} {k[1]:12} x{n}')

    print('\n== 3) stations: last frame they transmitted (data or management)')
    last = {}
    for r in rows:
        if st(r) in (0x0028, 0x0020, 0x0004, 0x0000, 0x0002, 0x000b, 0x000a) and r['wlan.ta'] and r['wlan.ta'] not in beacons:
            last[r['wlan.ta']] = (rel(r), hex(st(r)))
    for s, (t, k) in sorted(last.items(), key=lambda x: x[1]):
        print(f'{s}  last heard +{t:7.2f}s  ({k})')

    print('\n== 4) beacon gaps > 0.5 s, and long CTS reservations')
    for ap, bl in beacons.items():
        for a, b in zip(bl, bl[1:]):
            if rel(b) - rel(a) > 0.5:
                print(f'{ap}: no beacon from +{rel(a):.2f}s to +{rel(b):.2f}s ({rel(b) - rel(a):.2f}s)')
    cts = [r for r in rows if st(r) == 0x1c]
    long = [r for r in cts if int(r['wlan.duration'] or 0) > 10000]
    if cts:
        ras = Counter(r['wlan.ra'] for r in long)
        print(f'CTS frames: {len(cts)}, with duration > 10 ms: {len(long)}, '
              f'from +{rel(long[0]):.2f}s to +{rel(long[-1]):.2f}s, RA {dict(ras)}, duration {long[0]["wlan.duration"]} us')
    ```

```sh
cd ~/lab47                    # put mk47.py and det47.py here
python3 mk47.py data          # with a Python that has scapy
md5sum data/*.pcap
capinfos data/ap-3f-02_ch6_wids.pcap
```

**(Lab output)** Running it twice produced an identical file.

```text
8122 frames
127e94b93d3e11ea4b7de55d0896beb6  data/ap-3f-02_ch6_wids.pcap
Number of packets:   8122
Capture duration:    239.936463 seconds
First packet time:   2026-11-18 03:05:00.000000
Last packet time:    2026-11-18 03:08:59.936463
                     Number of packets = 8122
```

### 8.2 Counting frames by type { #census }

```sh
tshark -r data/ap-3f-02_ch6_wids.pcap -T fields -e wlan.fc.type_subtype -e _ws.col.Info \
  | awk -F'\t' '{split($2,a,","); print $1"\t"a[1]}' | sed -E 's/ +SN=.*//' | sort | uniq -c
```

**(Lab output)**

```text
      4 0x0002	Reassociation Request
      4 0x0003	Reassociation Response
     13 0x0004	Probe Request
     13 0x0005	Probe Response
   4610 0x0008	Beacon frame
      1 0x000a	Disassociate
     12 0x000b	Authentication
   1168 0x000c	Deauthentication
    134 0x001c	Clear-to-send
   1101 0x001d	Acknowledgement
      4 0x0020	Key (Message 1 of 4)
      4 0x0020	Key (Message 2 of 4)
      4 0x0020	Key (Message 3 of 4)
      4 0x0020	Key (Message 4 of 4)
   1046 0x0028	QoS Data
```

- Beacons (`0x0008`) are the most common at 4,610. Two SSIDs each go out every 102.4 ms.
- **Deauthentication (`0x000c`) numbers 1,168.** A frame you barely ever see on a healthy network turning up this often is itself the basis for the alert.
- Disassociation (`0x000a`) appears **exactly once**. As we'll see, that one is normal behaviour.
- Reassociation request/response (`0x0002`/`0x0003`) come in 4 pairs, and there are 4 handshakes (EAPOL, data frames as far as 802.11 is concerned). Those are the marks of knocked-off stations rejoining.
- CTS (`0x001c`) numbers 134. Normally it appears just once right after an RTS, so this too is abnormal.

### 8.3 The deauthentication spike { #lab-deauth }

det47.py's first check groups deauthentication and disassociation by 10-second bin, transmitter → receiver, reason code and whether protected.

```sh
python3 det47.py data/ap-3f-02_ch6_wids.pcap
```

**(Lab output, check 1)**

```text
+ 30s 0xa   5e:9a:31:c2:07:4d -> 00:22:1c:30:02:11  reason -      protected x1
+ 70s 0xc   00:22:1c:30:02:10 -> 00:23:4a:11:22:33  reason 0x0007 clear     x32
+ 70s 0xc   00:22:1c:30:02:10 -> 00:23:4a:55:66:77  reason 0x0007 clear     x32
+ 70s 0xc   00:23:4a:11:22:33 -> 00:22:1c:30:02:10  reason 0x0007 clear     x32
+ 70s 0xc   00:23:4a:55:66:77 -> 00:22:1c:30:02:10  reason 0x0007 clear     x32
+100s 0xc   00:22:1c:30:02:10 -> 00:23:4a:11:22:33  reason 0x0007 clear     x32
+100s 0xc   00:22:1c:30:02:10 -> 00:23:4a:55:66:77  reason 0x0007 clear     x32
+100s 0xc   00:23:4a:11:22:33 -> 00:22:1c:30:02:10  reason 0x0007 clear     x32
+100s 0xc   00:23:4a:55:66:77 -> 00:22:1c:30:02:10  reason 0x0007 clear     x32
+120s 0xc   00:22:1c:30:02:10 -> 00:23:4a:11:22:33  reason 0x0007 clear     x22
+120s 0xc   00:22:1c:30:02:10 -> 00:23:4a:55:66:77  reason 0x0007 clear     x22
+120s 0xc   00:23:4a:11:22:33 -> 00:22:1c:30:02:10  reason 0x0007 clear     x22
+120s 0xc   00:23:4a:55:66:77 -> 00:22:1c:30:02:10  reason 0x0007 clear     x22
+130s 0xc   00:22:1c:30:02:10 -> 00:23:4a:11:22:33  reason 0x0007 clear     x100
+130s 0xc   00:22:1c:30:02:10 -> 00:23:4a:55:66:77  reason 0x0007 clear     x100
+130s 0xc   00:23:4a:11:22:33 -> 00:22:1c:30:02:10  reason 0x0007 clear     x100
+130s 0xc   00:23:4a:55:66:77 -> 00:22:1c:30:02:10  reason 0x0007 clear     x100
+140s 0xc   00:22:1c:30:02:10 -> 00:23:4a:11:22:33  reason 0x0007 clear     x102
+140s 0xc   00:22:1c:30:02:10 -> 00:23:4a:55:66:77  reason 0x0007 clear     x102
+140s 0xc   00:23:4a:11:22:33 -> 00:22:1c:30:02:10  reason 0x0007 clear     x102
+140s 0xc   00:23:4a:55:66:77 -> 00:22:1c:30:02:10  reason 0x0007 clear     x102
+160s 0xc   00:22:1c:30:02:10 -> ff:ff:ff:ff:ff:ff  reason 0x0007 clear     x16
```

How to read it:

- Every deauthentication comes in a pair, **AP → station** and **station → AP**. The attacker forges both directions to make sure the station drops.
- **The reason code is always `0x0007`** ("Class 3 frame received from nonassociated station"). A tool stamping out the same value leaves no variety.
- There are short bursts at +72 s and +100 s (the targeted attack), then a relentless flood from +120 to +150 s (the stage that blocks connection outright). The 16 at +160 s are **broadcast**.
- Only the single disassociation at +30 s is **protected** (by PMF). That one is genuine; every deauthentication is **clear** (forged in plain text).

### 8.4 Is a frame "from the AP" really the AP's? { #lab-spoof }

A forged frame writes the AP's MAC as the source, but **it can't fake the other evidence as well**. det47.py's second check compares the deauthentication that impersonates the AP against that AP's **beacons** (signal strength and sequence number).

**(Lab output, check 2)**

```text
00:22:1c:30:02:10: beacon signal median -52 dBm, beacon SN ~3558
   deauth/disassoc "from" this AP: SN far from beacons  signal off   x592
```

- The AP's beacons are **about -52 dBm**, but the 592 impersonating deauthentication frames are **far off -52** (the attacker, right next to the sensor, at -36 dBm). The same radio couldn't produce signals this different.
- The **sequence number (SN)** doesn't fit either. A real AP stamps a continuous SN on every frame (lesson 4.6, section 2), but the forged frames' SN is far from the beacons', because the attacker numbered them from 0 with its own counter.

Here's one concrete moment. Look at the beacons just before the +72 s attack alongside the attack frames.

```sh
tshark -r data/ap-3f-02_ch6_wids.pcap -Y 'frame.time_relative>71.75 && frame.time_relative<72.02 && (wlan.fc.type_subtype==0x0008 || wlan.fc.type_subtype==0x000c)' \
  -T fields -e frame.number -e frame.time_relative -e wlan.fc.type_subtype -e wlan.ta -e wlan.seq -e radiotap.dbm_antsignal
```

**(Lab output)**

```text
2313	71.782445000	0x0008	00:22:1c:30:02:10	2968	-53
2314	71.785545000	0x0008	00:22:1c:30:02:11	1697	-54
2319	71.884845000	0x0008	00:22:1c:30:02:10	2969	-54
2320	71.887945000	0x0008	00:22:1c:30:02:11	1698	-50
2325	71.987245000	0x0008	00:22:1c:30:02:10	2971	-51
2326	71.990345000	0x0008	00:22:1c:30:02:11	1699	-51
2327	72.000000000	0x000c	00:22:1c:30:02:10	0	-34
2328	72.002100000	0x000c	00:23:4a:11:22:33	1	-36
2329	72.004200000	0x000c	00:22:1c:30:02:10	2	-37
2330	72.006300000	0x000c	00:23:4a:55:66:77	3	-37
2331	72.008400000	0x000c	00:22:1c:30:02:10	4	-38
2332	72.010500000	0x000c	00:23:4a:11:22:33	5	-38
```

- Beacon 2325: AP `00:22:1c:30:02:10`, SN **2971**, -51 dBm.
- The deauthentication from 2327 on: it impersonates the same AP, but its SN starts over at **0, 2, 4…** and the signal is **-34 to -38 dBm**. It can't be the same radio.
- The SN jumping by **2** is because the attacker stamps AP → station and station → AP in turn from one shared counter (the odd SNs went to the station → AP forgeries).

### 8.5 The effect: stations drop and rejoin { #lab-effect }

Let's follow what happened to V1 right after the deauthentication.

```sh
tshark -r data/ap-3f-02_ch6_wids.pcap -Y 'wlan.addr==00:23:4a:11:22:33 && !(wlan.fc.type_subtype==0x000c) && !(wlan.fc.type_subtype==0x001d) && frame.time_relative>71.5 && frame.time_relative<73.2' \
  -T fields -e frame.number -e frame.time_relative -e wlan.ta -e wlan.seq -e _ws.col.Info
```

**(Lab output)**

```text
2311	71.707157000	00:23:4a:11:22:33	759	QoS Data, SN=759, FN=0, Flags=.p.....T
2473	72.900000000	00:23:4a:11:22:33	760	Probe Request, SN=760, FN=0, Flags=........, SSID="CORP-WiFi"
2475	72.902000000	00:22:1c:30:02:10	2980	Probe Response, SN=2980, FN=0, Flags=........, BI=100, SSID="CORP-WiFi"
2478	72.910000000	00:23:4a:11:22:33	761	Authentication, SN=761, FN=0, Flags=........
2481	72.912000000	00:22:1c:30:02:10	2982	Authentication, SN=2982, FN=0, Flags=........
2483	72.920000000	00:23:4a:11:22:33	762	Reassociation Request, SN=762, FN=0, Flags=........, SSID="CORP-WiFi"
2485	72.923000000	00:22:1c:30:02:10	2983	Reassociation Response, SN=2983, FN=0, Flags=........
2487	72.930000000	00:22:1c:30:02:10	2984	Key (Message 1 of 4)
2489	72.934000000	00:23:4a:11:22:33	763	Key (Message 2 of 4)
2491	72.938000000	00:22:1c:30:02:10	2985	Key (Message 3 of 4)
2493	72.942000000	00:23:4a:11:22:33	764	Key (Message 4 of 4)
2497	73.076655000	00:22:1c:30:02:10	2987	QoS Data, SN=2987, FN=0, Flags=.p....F.
2499	73.077455000	00:23:4a:11:22:33	765	QoS Data, SN=765, FN=0, Flags=.p.....T
```

- Up to +71.7 s, V1 exchanges data normally (QoS Data). When the attack starts at 72 s, it stops dead.
- At +72.9 s, V1 begins to **reconnect**: probe → open authentication → **reassociation request** → a fresh 4-way handshake. That reconnect is exactly what the targeted attack was after.
- The reassociation request carries a **PMKID** (below): fast roaming (PMK caching) that skips 802.1X re-authentication. The PMKID from the section 3 supplement is visible on the air right here.

```sh
tshark -r data/ap-3f-02_ch6_wids.pcap -Y 'wlan.fc.type_subtype==0x0002' -O wlan.mgt | grep -E "Current AP|PMKID"
```

**(Lab output, excerpt)**

```text
        Current AP: 00:22:1c:30:02:10 (00:22:1c:30:02:10)
            PMKID Count: 1
            PMKID List
                PMKID: a198125a62a601108eaf206e2a5bbb8d
        Current AP: 00:22:1c:30:02:10 (00:22:1c:30:02:10)
            PMKID Count: 1
```

From +128 to +150 s the attack doesn't stop, so V1 and V2 **can't complete a reconnect** and only probe over and over. det47.py's third check shows when each station **last transmitted**.

**(Lab output, check 3)**

```text
00:23:4a:11:22:33  last heard + 144.60s  (0x4)
00:23:4a:55:66:77  last heard + 145.30s  (0x4)
5e:9a:31:c2:07:4d  last heard + 236.49s  (0x28)
00:23:4a:77:88:99  last heard + 239.94s  (0x28)
```

- V1 and V2 last appear with a **probe request at +144 to +145 s**. After that they vanish from the air, shut out by the relentless deauthentication.
- V3 and G1, by contrast, keep sending data to the end of the capture (+236 to +240 s). V3 is on CORP-WiFi yet wasn't affected (next section).

### 8.6 What PMF prevented { #lab-pmf }

The 16 **broadcast deauthentication** frames at +160 s target every station in range. Yet V3 (`00:23:4a:77:88:99`) sends data again the very next moment.

**(Lab output, around +160 s)**

```text
6139	160.000000000	00:22:1c:30:02:10	ff:ff:ff:ff:ff:ff	1152	-35	Deauthentication, SN=1152, FN=0, Flags=........
6140	160.010200000	00:22:1c:30:02:10	ff:ff:ff:ff:ff:ff	1153	-38	Deauthentication, SN=1153, FN=0, Flags=........
6141	160.020400000	00:22:1c:30:02:10	ff:ff:ff:ff:ff:ff	1154	-36	Deauthentication, SN=1154, FN=0, Flags=........
6155	160.142800000	00:22:1c:30:02:10	ff:ff:ff:ff:ff:ff	1166	-38	Deauthentication, SN=1166, FN=0, Flags=........
6156	160.153000000	00:22:1c:30:02:10	ff:ff:ff:ff:ff:ff	1167	-36	Deauthentication, SN=1167, FN=0, Flags=........
6165	160.497285000	5e:9a:31:c2:07:4d	00:22:1c:30:02:11	3409	-72	QoS Data, SN=3409, FN=0, Flags=.p.....T
6177	161.062558000	00:23:4a:77:88:99	00:22:1c:30:02:10	2032	-61	QoS Data, SN=2032, FN=0, Flags=.p.....T
```

- V3's connection uses PMF (802.11w), so it **ignores the unprotected deauthentication**. That's why it stayed connected while V1 and V2 were thrown off.
- The single disassociation at +35 s (G1) was **protected** (section 8.3). That one isn't an attack; G1 left the network **normally**. At +80 s, G1 rejoins with **SAE (WPA3)** (authentication algorithm 3, a commit/confirm exchange). Telling a protected disassociation from a forged deauthentication is the crux.

### 8.7 The CTS flood { #lab-cts }

det47.py's fourth check looks at beacon gaps and long CTS reservations.

**(Lab output, check 4)**

```text
00:22:1c:30:02:10: no beacon from +199.99s to +204.08s (4.10s)
00:22:1c:30:02:11: no beacon from +199.99s to +204.09s (4.10s)
CTS frames: 134, with duration > 10 ms: 134, from +200.00s to +203.99s, RA {'02:6b:91:4e:a0:17': 134}, duration 32767 us
```

- From +200 to +204 s, both SSIDs' beacons **stop completely for 4.1 seconds**. Even the legitimate AP couldn't get on the air.
- In that window, **134 CTS frames** all carry a reservation of **32,767 µs** (the maximum). The receiver (RA) is a single address, `02:6b:91:4e:a0:17`, which never actually communicates anywhere in the capture (a reservation into thin air).
- One every 30 ms keeps the reservation unbroken. This is the CTS from lesson 4.6, section 4, used as **an attack tool rather than a defence**.

```sh
tshark -r data/ap-3f-02_ch6_wids.pcap -Y 'frame.time_relative>199.9 && frame.time_relative<200.12' \
  -T fields -e frame.number -e frame.time_relative -e wlan.ra -e wlan.duration -e _ws.col.Info
```

**(Lab output)**

```text
7109	199.987326000	ff:ff:ff:ff:ff:ff	0	Beacon frame, SN=338, FN=0, Flags=........, BI=100, SSID="CORP-WiFi"
7110	199.990426000	ff:ff:ff:ff:ff:ff	0	Beacon frame, SN=2986, FN=0, Flags=........, BI=100, SSID="CORP-Guest"
7111	200.000000000	02:6b:91:4e:a0:17	32767	Clear-to-send, Flags=........
7112	200.030000000	02:6b:91:4e:a0:17	32767	Clear-to-send, Flags=........
7113	200.060000000	02:6b:91:4e:a0:17	32767	Clear-to-send, Flags=........
7114	200.090000000	02:6b:91:4e:a0:17	32767	Clear-to-send, Flags=........
```

Beacons come out normally until just before 200 s (frames 7109 and 7110), then stop once the CTS starts. When the CTS ceases at 204 s, the beacons revive straight away.

## 9. Interpreting this in a real investigation { #in-practice }

- **Pulling the case together.** On channel 6 the same attacker (always at -36 dBm) targeted V1 and V2 from 12:06 with deauthentication to provoke reconnects (signs of handshake harvesting), then blocked connection outright, and at 12:08 paralysed the channel for 4 seconds with CTS. It's the same third floor as the rogue AP in 4.5 and 4.6, so check BSSID, signal and timing to see whether it's **continuous activity by the same attacker**.
- **Telling normal from attack.** Not every deauthentication is an attack. Separate them by whether the **signal strength and sequence number disagree with the AP's beacons**, whether the frame is **protected by PMF**, and whether the **reason code is uniform**. G1's disassociation was normal.
- **Impact and scope.** V1 and V2 lost the network for tens of seconds to minutes, and their handshakes were exposed on the air during the reconnects. Being an 802.1X network, those handshakes don't crack straight to a passphrase, but PMKID and session details were revealed, so review the related accounts and the certificate policy.
- **Countermeasures.** Applying **PMF required** to corporate SSIDs (as with V3) blocks most forged deauthentication and disassociation. CTS and RF interference are hard to stop at the protocol level, so lean on the WIDS alert, channel-change logs and spectrum analysis for **detection and location**. Keep baselines (trusted BSSIDs, SSIDs per location, the normal deauthentication rate).
- **Preserving evidence.** Preserve the original monitor capture, the WIDS alert log (time, type, AP involved) and the controller's channel-change and rogue AP records together, and hash them. Write the basis for the forgery finding (the signal and SN mismatch) into the report as numbers.

## 10. 2026 supplement { #updates-2026 }

!!! info "[Supplement] PMF has sharply reduced deauthentication attacks"
    As V3 shows in this lab, with **Protected Management Frames (PMF, 802.11w)** the post-association deauthentication and disassociation are protected, so forged frames are ignored. PMF is **mandatory** on WPA3-only networks and in the 6 GHz band (lesson 4.5, section 8; lesson 4.6, section 10). As the list in lesson 4.6, section 3.1, shows, though, **pre-association frames** (beacon, probe, authentication, association) are still unprotected, so other ways to provoke a reconnect, and rogue APs, remain. In a capture, the MFPC/MFPR bits in RSN Capabilities tell you whether PMF is supported or required (lesson 4.6, section 10).

!!! info "[Supplement] The PMKID attack gets the material without a handshake"
    As in section 3, without waiting for or provoking a client's reconnect, the **PMKID in an AP's M1** alone yields material for offline guessing, a technique in wide use since 2018. So the classic "collect a handshake by deauthentication" pattern is less common now, and attackers often **quietly scrape only the PMKID**. That means the absence of a deauthentication spike isn't reassuring. Check whether the reassociation requests and M1 in your capture contain a PMKID.

!!! info "[Changed] The SSID Confusion attack (CVE-2023-52424)"
    Disclosed in May 2024, the **SSID Confusion** attack exploits a gap in the 802.11 standard. It uses the facts that the 4-way handshake **doesn't protect the SSID** and that the SSID isn't always used in deriving the session keys, to make a victim believe they've joined a network of the trusted name while actually connected to a different, untrusted one. It's a new variant in the rogue AP family. Proposed fixes include folding the SSID into key derivation and beacon protection. In an investigation, watch for traces of the same credentials joining different SSIDs/BSSIDs.

## 11. Summary { #summary }

- Wireless attacks split into **offline** (listening only, hard to detect) and **online** (transmitting, leaving traces).
- The five values needed for WPA2-PSK passphrase guessing (SSID, two MACs, two nonces) are **in clear text**, so one handshake enables offline guessing. The only thing the attacker lacks is the PSK, and the check is the MIC verification from lesson 4.6, section 8.7.
- **Deauthentication and disassociation attacks** work without PMF. Forged frames come in a spike, carry a uniform reason code, and **disagree with the real AP's beacons in signal strength and sequence number**. Attackers also use them to provoke reconnects (to harvest handshakes).
- **KRACK** shows up as retransmitted handshakes and a PN that goes backwards; a **CTS/RF denial of service** as a total stop and long CTS reservations; a **rogue AP** as a new BSSID for the same SSID.
- A station using **PMF** ignores forged deauthentication. Telling **protected frames (normal) from plain-text forgeries (attack)** in a capture is the crux of interpretation.
- An investigator must not casually use the same techniques on a live network. Detection comes from the WIDS alert, channel-change logs, baselines, and the signal, SN and PMF clues in the capture.

## Review questions { #review }

**Question 1. (Offline/online)** If an attacker quietly collected traffic over several days, could you detect that from a capture or a WIDS?

??? success "Answer and explanation"
    In practice, no. Purely passive collection (monitor mode) transmits nothing, so it leaves no electronic trace. The most you get is physically spotting the "shady character with an antenna". What you can detect is the **online** stage where the attacker transmits (deauthentication, a rogue AP, a CTS flood).

**Question 2. (Spotting forgeries)** Your capture has hundreds of deauthentication frames shown as sent by AP `00:22:1c:30:02:10`. How do you tell whether that AP really sent them?

??? success "Answer and explanation"
    Compare two things against that AP's **beacons**. (1) **Signal strength**: if the beacons are around -52 dBm but the deauthentication is at -34 to -38 dBm, it's a different radio. (2) **Sequence number (SN)**: a real AP stamps a continuous SN, but the forged frames' SN is far from the beacons' (from 0, on the attacker's own counter). On top of that, a uniform reason code (`0x0007`) and frames coming in both-direction pairs are signs of forgery.

**Question 3. (PMF)** The same broadcast deauthentication was received, yet V1 and V2 dropped while V3 was fine. Why?

??? success "Answer and explanation"
    Because V3's connection uses **PMF (802.11w)**. PMF protects post-association deauthentication and disassociation, so the device ignores unprotected (forged) frames. V1 and V2 were associated without PMF, so they took the forged frames at face value and dropped. The countermeasure is to apply PMF required to corporate SSIDs.

**Question 4. (Normal vs attack)** There's one disassociation at +35 s that we said wasn't an attack. How did you tell it from the attack deauthentication?

??? success "Answer and explanation"
    That disassociation was **protected** (by PMF). A forged frame can't be protected, as it has no key, so a protected management frame is one the station and AP exchanged **normally**. Indeed, that phone (G1) rejoined with SAE a moment later. Looking at the protected bit (`wlan.fc.protected`) together with the reason code and signal tells them apart.

**Question 5. (Provoked reconnect)** Why would an attacker send deauthentication while claiming destruction isn't the goal? What trace in the capture hints at the intent?

??? success "Answer and explanation"
    To knock a station off so it **reconnects immediately (a fresh 4-way handshake)**, then capture that handshake for offline passphrase guessing (or to scrape a PMKID). In the capture, the trace is **reassociation requests and handshakes crowding in right after a short burst of deauthentication** (+72 s, +100 s). That pattern differs from the long flood that blocks connection outright (from +128 s).

**Question 6. (CTS flood)** In one window there's no traffic at all for 4 seconds, not even the AP's beacons. What do you suspect, and how do you confirm it?

??? success "Answer and explanation"
    A **denial of service abusing CTS**. Look at the CTS frames in that window: the reservation (duration) is abnormally long (here the maximum, 32,767 µs), they go only to one address that never actually communicates, and they come without pause. Receiving stations are forced to stay quiet for that time, and the channel stops. Look at the wireless controller's channel-change logs and spectrum records too, and track the device down by where it occurs.

## References { #references }

- Tools used in the working environment: Python 3.13, scapy 2.8.0, tshark and capinfos 4.2.2. Output obtained on the afternoon of 13 December 2026 (KST). With no wireless card available, no attack tools were run; the capture bearing the traces was built and analysed first-hand.
- Hashcat Wiki, [Cracking WPA/WPA2](https://hashcat.net/wiki/cracking_wpawpa2) (hash mode 22000, PMKID and EAPOL, `.hccapx` deprecated). Checked 13 December 2026.
- Hashcat Forum, [Plugins 2500/2501 and 16800/16801 are deprecated](https://hashcat.net/forum/thread-10253.html) (old modes deprecated, folded into 22000). Checked 13 December 2026.
- NVD, [CVE-2023-52424](https://nvd.nist.gov/vuln/detail/CVE-2023-52424) (the SSID Confusion attack, disclosed 2024-05-17). Checked 13 December 2026.
- In this series: [lesson 4.5](wireless-basics.md) (modes, finding rogue AP candidates), [lesson 4.6](wireless-frames.md) (frame structure, the 4-way handshake, MIC verification). In an investigation, read wireless controller, WIDS and endpoint logs alongside the capture. Next lesson: 4.8 (command-line tools).

!!! note "About this page"
    A personal study note rewritten from a range of learning materials. The lab capture was generated with the scripts on this page, and the analysis output was produced first-hand in this environment. The case, names and addresses are hypothetical.
