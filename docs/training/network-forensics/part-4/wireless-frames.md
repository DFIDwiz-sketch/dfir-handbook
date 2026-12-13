---
title: "4.6 — Reading 802.11 frames: management, control and data frames, four addresses and ToDS/FromDS"
tags:
  - training
  - network-forensics
  - wireless
  - "802.11"
---

# 4.6 — Reading 802.11 frames: management, control and data frames, four addresses and ToDS/FromDS { #wireless-frames }

!!! abstract "What this lesson covers"
    - What an 802.11 frame looks like: a layer 2 header that replaces the Ethernet header, and the **Frame Control** field (type, subtype, flags)
    - The three frame types: **management** (beacons, probes, authentication, association), **control** (RTS, CTS, ACK) and **data**, and what each is worth to an investigation
    - The frames that management frame protection (802.11w, PMF) **can't protect**, and tagged parameters (SSID, channel, RSN)
    - **The ToDS/FromDS bits and the four address fields**: why one MAC address can turn up in two fields, and why station-to-station traffic is captured **twice**
    - The WPA2-PSK key hierarchy (PSK → PMK → PTK, plus the GTK), the **4-way handshake**, and decrypting with Wireshark and tshark
    - Lab: in a 40-second capture locked to the rogue AP's channel, read the join sequence, compare what you can tell without the key with what the key reveals, and check the keys by working them out by hand (run first-hand)
    - [Caution] Traffic from a station whose handshake you missed won't decrypt, even with the right passphrase (checked first-hand)

!!! note "Lab environment and conventions"
    As in lesson 4.5, this working environment has **no wireless card**. The lab capture was built from 802.11 frames generated with Python 3.13, scapy 2.8.0 and cryptography 51.0.1, **with real WPA2 key derivation and real CCMP encryption**, and analysed with tshark, editcap and capinfos 4.2.2 and airdecap-ng 1.7. **(Lab output)** was produced on the afternoon of 13 December 2026 (KST). The case is **(hypothetical)**; names, addresses and passwords are all made up.

## 1. The situation: locking on to channel 11 { #situation }

**(Hypothetical case)** In lesson 4.5 the security team found a `CORP-WiFi` network in the third-floor survey that wasn't on the asset register (channel 11, PSK, BSSID `b8:27:eb:5a:07:c3`). Around midday that day (18 November), the team **locked a second USB adapter to channel 11** and started capturing again near that AP. Below are the first 40 seconds of that capture (12:10:00 to 12:10:40 KST).

That afternoon they found a small device (a Raspberry Pi) plugged into a power point next to the water cooler in the kitchenette. On the noticeboard beside it was a sign reading "**Network security check in progress: temporary Wi-Fi password `Welcome2CorpWiFi`**". The same passphrase was in the device's `hostapd.conf`. In this lesson we learn how 802.11 frames are put together, then use that passphrase to decrypt the midday capture and work out **who joined and what they did**.

## 2. What an 802.11 frame looks like { #frame-layout }

802.11 is a **layer 2 framing format**. On wireless, the 802.11 header does the job the Ethernet header does on a wired network, and the IP packet sits inside it. The conversion happens in the **wireless card's driver**. So if you capture with tcpdump or Wireshark in managed mode, the driver has already reshaped the traffic to look like Ethernet, and you can't even tell it went over the air (lesson 4.5, section 6.7). That is why **how a capture was taken** changes how you read it.

In a monitor-mode capture, a single data frame looks like this.

```text
[radiotap]  receive info: channel, rate, signal strength (not on the air; added by the capture device)
[802.11 MAC header]
  Frame Control (2 bytes)  <- type, subtype, flags
  Duration/ID   (2 bytes)
  Address 1     (6 bytes)
  Address 2     (6 bytes)
  Address 3     (6 bytes)
  Sequence Control (2 bytes)  <- sequence number (SN) and fragment number (FN)
  Address 4     (6 bytes, only when ToDS and FromDS are both 1)
  (QoS Control, 2 bytes, for QoS data)
[security header]  8-byte CCMP header (when encrypted)
[body]  LLC/SNAP + IP packet ... (all ciphertext when encrypted)
[MIC, 8 bytes]  (CCMP)
[FCS, 4 bytes]  (only if the card passes it up)
```

### 2.1 Frame Control { #frame-control }

The first two bytes, **Frame Control**, hold almost everything the receiver needs to know about how to handle the frame.

| Field | Meaning | Wireshark field |
| --- | --- | --- |
| Type | 0 management, 1 control, 2 data | `wlan.fc.type` |
| Subtype | The kind of frame within the type (beacon, ACK, QoS data and so on) | `wlan.fc.subtype` |
| ToDS / FromDS | **Which leg** the frame is on (section 6) | `wlan.fc.tods`, `wlan.fc.fromds`, or both together as `wlan.fc.ds` |
| More Fragments, Retry | More fragments follow; this is a retransmission | `wlan.fc.frag`, `wlan.fc.retry` |
| Power Management, More Data | Station is going into power save; the AP has more data buffered | `wlan.fc.pwrmgt`, `wlan.fc.moredata` |
| Protected | The body is **encrypted** | `wlan.fc.protected` |
| +HTC/Order | An extended control field is present | `wlan.fc.order` |

Wireshark combines type and subtype into `wlan.fc.type_subtype`. These are the values you'll reach for most often in an investigation.

| Type | Subtype | `wlan.fc.type_subtype` |
| --- | --- | --- |
| Management | Association request / response | `0x0000` / `0x0001` |
| Management | Probe request / response | `0x0004` / `0x0005` |
| Management | Beacon | `0x0008` |
| Management | Disassociation | `0x000a` |
| Management | Authentication / Deauthentication | `0x000b` / `0x000c` |
| Management | Action | `0x000d` |
| Control | RTS / CTS / ACK | `0x001b` / `0x001c` / `0x001d` |
| Data | Data / Null / QoS data / QoS Null | `0x0020` / `0x0024` / `0x0028` / `0x002c` |

The `Flags=.p.....T` at the end of the Info column shows the flags one character each. Reading from the high bit of the flags byte, they are Order, **Protected (`p`)**, More Data, Power Mgmt, Retry, More Fragments, **FromDS (`F`)** and **ToDS (`T`)**, with a `.` for each bit that's off. `.p.....T` means "encrypted, station to AP".

## 3. Management frames { #management }

Management frames, as the name says, **run** the wireless network. Beacons, in which an AP advertises its name and capabilities; probe requests, in which a station looks for networks it knows; and authentication, association, deauthentication and disassociation, which handle joining and leaving, all belong here. Because they decide who may join an AP and who stays joined, they concern the stations that are associated with that BSS or trying to be.

Management frames matter to an investigation for these reasons.

- **They're usually not encrypted.** Even without any content, they record who joined and left which network, and when.
- **They help you narrow down location.** Signal strength measured from several spots, or a signal map you draw by walking around, lets you estimate where APs and stations are.
- **Attackers read them too.** Everything about which security modes and rates a network supports is in its beacons and probe responses.
- **Attackers forge them.** Forging deauthentication frames to knock stations off, or mimicking beacons to build a rogue AP, both rely on management frames (lesson 4.7).

### 3.1 Management frames that can't be protected { #pmf-limits }

802.11w (PMF, Protected Management Frames) adds encryption or integrity checks to some management frames. But **the frames used before association and during the 4-way handshake can't be protected, because there are no keys yet.** These subtypes are not protected even under 802.11w:

- Beacon, probe request, probe response
- Authentication, association request, association response
- ATIM (ad hoc power-save announcement) and spectrum management action frames

What PMF does protect is deauthentication and disassociation **after association**, plus "robust" action frames. So turning PMF on makes the forged-deauthentication attack in lesson 4.7 much harder, but a rogue AP that mimics beacons is still possible. See also the supplement in section 10.

### 3.2 The SSID and tagged parameters { #tags }

The body of a management frame such as a beacon or probe response has **fixed fields** (timestamp, beacon interval, capability information) followed by **tagged parameters**. Each tag is `number (1 byte) + length (1 byte) + value`, so a receiver can skip any tag it doesn't understand.

| Tag number | Name | What you look at in an investigation |
| --- | --- | --- |
| 0 | SSID | The network name. A hidden network has length 0 or a value padded with zeros (lesson 4.5) |
| 1, 50 | Supported Rates, Extended Supported Rates | Supported rates; a clue to the kind of device |
| 3 | DS Parameter Set | **Current channel** |
| 5 | TIM | Beacons only; flags data buffered for stations in power save |
| 7 | Country | Country code with permitted channels and power |
| 45, 61 / 191 / 255 | HT / VHT / Extension (HE, EHT) | 802.11n/ac/ax/be capabilities |
| **48** | **RSN** | **Security**: group and pairwise ciphers (CCMP and so on), key management (PSK, 802.1X, SAE), whether PMF is supported or required |
| 221 | Vendor Specific | Vendor extensions: legacy WPA (v1), WPS, WMM and so on |

Beacons normally go out **every 102.4 ms** (about ten a second), which makes them the most common frame in a capture. Hiding the SSID still leaves the name in plain text in the probe responses and association requests of every join, so hiding it isn't a security feature (lesson 4.5, section 6.5). Attackers sometimes forge a deauthentication frame to knock a station off briefly, then listen to it rejoin to learn the name.

Among a beacon's fixed fields, the **timestamp (TSF)** is the AP radio's microsecond timer. It usually keeps counting up from when the radio came on, so it's a clue to **when the device was switched on**. Some devices and drivers reset or adjust it, though, so use it only for cross-checking against other records.

## 4. Control frames: rules for sharing the air { #control }

**Analogy: a meeting held over walkie-talkies.** Wired Ethernet is like a meeting where everyone sits in one room. You can listen while you talk, so if two people start at once they notice straight away, pause, and try again (CSMA/CD, collision **detection**). Wireless is **a walkie-talkie**. While you're talking you can't hear anyone else, and you can't hear someone on the far side of the room at all (a station the AP can hear but you can't: the "hidden node" problem). So the rule is **ask before you speak, and say "got it" once you've heard** (CSMA/CA, collision **avoidance**).

Control frames carry that rule.

- **RTS (Request to Send)**: "I'm about to send this much." It carries both the receiver (RA) and transmitter (TA) addresses.
- **CTS (Clear to Send)**: "Go ahead." It carries **only the receiver address (RA)**. Stations nearby that hear it stay quiet for the duration.
- **ACK**: "Got it." Again **only an RA**. One follows straight after every unicast frame. Broadcasts aren't acknowledged.

Control frames are **not encrypted**, and rather than belonging to a particular SSID or BSSID they work **per channel**, because they're a rule that every station and AP on that channel follows together. Their own evidential value is low, but they do show **traces of other activity**, such as congestion on the channel or a denial of service that abuses RTS/CTS. CTS and ACK carry no transmitter address, which is why Wireshark's Source column is blank for them.

## 5. Data frames and the single protection bit { #data }

Data frames are why a wireless network exists at all. Their body carries an LLC/SNAP header and the IP packet, and most network forensic work ends up here. These days most are sent as **QoS data** (`0x0028`). This lesson's lab capture uses plain data frames (`0x0020`) to keep things simple, so on real captures filter for both (`wlan.fc.type == 2`).

Data frames are the **only frame type** that can be encrypted (apart from management frames protected by PMF). Yet the header has just **one Protected bit** to say "encrypted". That bit alone can't tell you whether it's WEP, WPA (TKIP) or WPA2/WPA3 (CCMP/GCMP), so you work out the security mode from the **RSN tag in beacons and probe responses** (or vendor tag 221 for legacy WPA). Some very old tools label every frame with the protection bit set as WEP; replace any tool like that with something current.

!!! tip "Clues in the security header"
    The security header straight after the 802.11 header also helps. WEP uses a 4-byte IV, while TKIP and CCMP use an 8-byte header with the **ExtIV bit (0x20 in the fourth byte)** set. Wireshark decodes the CCMP header as `CCMP parameters`, and the **PN (packet number)** inside it goes up by one per transmitter and key. Even so, make the final call from the RSN tag.

## 6. ToDS/FromDS and the four addresses { #addresses }

### 6.1 The AP "re-frames" what it forwards { #reframing }

**Analogy: the office mailroom.** Two stations in the same BSS don't talk to each other directly. A letter from A to B goes first to **the mailroom (the AP)**, which **moves it into a fresh envelope** and sends it on to B. So the same letter crosses the air **twice**: once on the A → AP leg (**ToDS**, towards the distribution system) and once on the AP → B leg (**FromDS**, from the distribution system). When the envelope changes, so does what's in the address fields.

**Where the analogy breaks down.** A real mailroom passes the original letter along unchanged, but an AP **re-encrypts** it. The A → AP leg is encrypted with A's key and the AP → B leg with B's, so the two ciphertexts on the air look nothing alike. Without the keys you may not even be able to tell they carry the same content.

Captured in managed mode on B, this ICMP echo request appears once, as normal, and you can't even tell A is a wireless station. Captured in monitor mode, **both legs are captured**, so the packet looks duplicated. If you don't check ToDS/FromDS, it's easy to misread it as "the same packet arrived twice".

### 6.2 What the address fields mean { #address-table }

An 802.11 header **always has at least three address fields**, and uses four in WDS (mesh and the like), where APs pass frames between themselves. **The ToDS and FromDS bits decide** what goes in each one. The same field number means different things in different situations, so think in terms of **roles (RA, TA, DA, SA, BSSID)** rather than field numbers.

| ToDS | FromDS | `wlan.fc.ds` | Situation | Address 1 | Address 2 | Address 3 | Address 4 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 0 | 0 | `0x00` | Management and control frames, IBSS (ad hoc) | DA | SA | BSSID | none |
| 1 | 0 | `0x01` | Station → AP | **BSSID** (=RA) | SA (=TA) | DA | none |
| 0 | 1 | `0x02` | AP → station | DA (=RA) | **BSSID** (=TA) | SA | none |
| 1 | 1 | `0x03` | AP → AP (WDS, mesh) | RA | TA | DA | SA |

- **RA/TA** (receiver and transmitter) are the radios actually exchanging the frame **on this leg**. The ACK goes back to the TA.
- **DA/SA** (final destination and original source) are the **two ends**: the layer 2 addresses that correspond to the IP packet's source and destination.
- When a station talks to the AP itself (for example, the AP's sign-in page), **the same MAC appears in two fields**. AP → station puts the AP's MAC in Address 2 (BSSID = TA) and Address 3 (SA); station → AP puts it in Address 1 (BSSID = RA) and Address 3 (DA). You never see this on a wired network, so it's confusing at first.

Wireshark gives you role-based fields instead of field numbers: `wlan.ra`, `wlan.ta`, `wlan.da`, `wlan.sa`, `wlan.bssid`, plus `wlan.addr`, which matches any field. Use these names in filters and columns.

## 7. Managed mode, monitor mode, and decryption { #decryption }

### 7.1 What you can see { #what-you-see }

- **Managed mode**: captured on a station that's joined to the network (and so knows the passphrase). You see **Ethernet-shaped** traffic after the driver has decrypted it. No 802.11 headers and no management or control frames.
- **Monitor mode, no key**: every frame is visible, but encrypted data frames appear in Wireshark simply as `Data`. All you have is **addresses, timing, size and direction**. That alone lets you infer quite a lot (section 8.5).
- **Monitor mode, with the key**: if you later get hold of the passphrase (PSK) or PMK, you can decrypt the capture you took earlier. That's why attackers **keep captures** even without the key, and decrypt them once they've guessed or socially engineered the passphrase. The same goes for investigators: as in this case, seizing the device and pulling the passphrase from its configuration file lets you decrypt the capture taken at midday.
- **Monitor mode, unencrypted network**: the content is visible as is. You can see the 802.11 header and everything from IP upwards together.

### 7.2 The WPA2-PSK key hierarchy { #key-hierarchy }

```text
Passphrase (PSK, 8-63 characters) + SSID
   | PBKDF2-HMAC-SHA1, 4096 iterations
   v
PMK (256 bits)  <- with WPA2-PSK, the same for every station on the network
   | + AP address + station address + ANonce (AP random) + SNonce (station random)
   |   (exchanged in the 4-way handshake)
   v
PTK = KCK (handshake MIC) | KEK (wraps the GTK) | TK (encrypts data)   <- different per station and per association

GTK (group key): chosen by the AP and sent, wrapped with the KEK, in handshake message 3. Used for broadcast and multicast; the same for every station
```

The PMK isn't created by the handshake; it's fixed by **the passphrase and SSID alone**. What the handshake creates is the **PTK**, and the two random nonces go into it. So even with the passphrase, **if you didn't capture that station's handshake (its nonces), you can't derive that station's TK.** The 4-way handshake goes like this.

| Message | Direction | Contents | Key Information (this lab) |
| --- | --- | --- | --- |
| M1 | AP → station | ANonce | `0x008a` |
| M2 | Station → AP | SNonce, the station's RSN tag, **MIC** (computed with the KCK) | `0x010a` |
| M3 | AP → station | ANonce, RSN tag and **GTK** (encrypted with the KEK), MIC, install instruction | `0x13ca` |
| M4 | Station → AP | Confirmation, MIC | `0x030a` |

Because the MIC in M2 is computed with the KCK, you can try passphrase candidates one by one and see whether the MIC matches: **offline passphrase guessing**. That's the heart of attacks on WPA2-PSK, covered in lesson 4.7. In section 8.7 of this lab we use the same calculation to confirm the seized passphrase is right.

### 7.3 Decrypting with Wireshark and tshark { #wireshark-keys }

- **Wireshark**: Edit → Preferences → Protocols → IEEE 802.11 → tick "Enable decryption" → Decryption keys → Edit, and add a key.
  - `wpa-pwd`: in the form `passphrase:SSID` (for example `Welcome2CorpWiFi:CORP-WiFi`). Wireshark works out the PMK.
  - `wpa-psk`: the PMK as 64 hex digits. You don't need the SSID, and it's what you use when you're given the PMK rather than the passphrase.
- **tshark**: give the same settings on the command line.

```sh
tshark -r capture.pcap -o wlan.enable_decryption:TRUE \
  -o 'uat:80211_keys:"wpa-pwd","passphrase:SSID"'
```

- **airdecap-ng** (part of the aircrack-ng suite): saves the decrypted result as a separate **Ethernet-shaped pcap** with the 802.11 headers stripped. Handy for passing to other tools (Zeek, NetworkMiner and so on).

Wireshark's official guidance says **all four handshake messages must be present** for the session you want to decrypt, and suggests using the `eapol` filter to find them.

## 8. Lab: reading the channel 11 capture of the rogue AP { #lab }

### 8.1 Lab data { #lab-data }

??? note "How the lab data is made up (answers)"
    - Rogue AP `CORP-WiFi`, BSSID `b8:27:eb:5a:07:c3`, channel 11, WPA2-PSK (CCMP), no PMF, AP address 10.66.0.1
    - Corporate laptop V1 `00:23:4a:11:22:33` (the same laptop as in lesson 4.5, 10.66.0.23) and another laptop V2 `00:23:4a:55:66:77` (10.66.0.24)
    - V2 joins at +2.31 s and V1 at +10.52 s (probe → authentication → association → 4-way handshake)
    - V1 opens the AP's "sign-in page" and enters a work account. Then V1 pings V2 twice

??? example "mk46.py (builds the lab capture; needs scapy and cryptography)"
    ```python
    #!/usr/bin/env python3
    """mk46.py (lab 4.6, hypothetical case): a fixed-channel (11) monitor-mode capture of the unknown
    'CORP-WiFi' AP from lesson 4.5. Two laptops join it with WPA2-PSK (real 4-way handshake, real CCMP),
    one opens a login page on the AP and pings the other.
    Usage: python3 mk46.py OUTDIR   (needs scapy and cryptography)"""
    import sys, os, random, struct, hmac, hashlib
    from cryptography.hazmat.primitives.ciphers.aead import AESCCM
    from cryptography.hazmat.primitives.keywrap import aes_key_wrap
    from scapy.all import (RadioTap, Dot11, Dot11Beacon, Dot11ProbeReq, Dot11ProbeResp, Dot11Auth, Dot11AssoReq,
                           Dot11AssoResp, Dot11Elt, Dot11EltRates, Dot11EltDSSSet, Dot11EltRSN, AKMSuite,
                           RSNCipherSuite, IP, TCP, ICMP, ARP, PcapWriter, raw)

    random.seed(46)
    OUT = sys.argv[1]
    os.makedirs(OUT, exist_ok=True)
    SSID, PASS = b'CORP-WiFi', b'Welcome2CorpWiFi'    # as found in the seized device's hostapd.conf
    AP = 'b8:27:eb:5a:07:c3'
    V1, V2 = '00:23:4a:11:22:33', '00:23:4a:55:66:77'
    IP_AP, IP_V1, IP_V2 = '10.66.0.1', '10.66.0.23', '10.66.0.24'
    T0 = 1794971400.0                                  # 2026-11-18 03:10:00 UTC = 12:10 KST
    TSF0 = 10032400000                                 # AP's TSF timer (microseconds since its radio came up) at T0
    mac = lambda m: bytes.fromhex(m.replace(':', ''))

    # ---------- WPA2-PSK key hierarchy ----------
    PMK = hashlib.pbkdf2_hmac('sha1', PASS, SSID, 4096, 32)
    def prf(key, label, data, nbytes):
        out, i = b'', 0
        while len(out) < nbytes:
            out += hmac.new(key, label + b'\x00' + data + bytes([i]), hashlib.sha1).digest()
            i += 1
        return out[:nbytes]
    def ptk(aa, spa, anonce, snonce):
        a, s = mac(aa), mac(spa)
        data = min(a, s) + max(a, s) + min(anonce, snonce) + max(anonce, snonce)
        p = prf(PMK, b'Pairwise key expansion', data, 48)
        return p[:16], p[16:32], p[32:48]                 # KCK, KEK, TK

    RSN_IE = bytes.fromhex('30140100000fac040100000fac040100000fac020000')   # CCMP / CCMP / PSK, no PMF
    GTK = bytes(random.getrandbits(8) for _ in range(16))

    def eapol_key(info, replay, nonce, mic_key=None, data=b''):
        body = struct.pack('!BHHQ', 2, info, 16, replay) + nonce + b'\0' * 16 + b'\0' * 8 + b'\0' * 8 + b'\0' * 16 + struct.pack('!H', len(data)) + data
        frame = struct.pack('!BBH', 2, 3, len(body)) + body
        if mic_key:
            mic = hmac.new(mic_key, frame, hashlib.sha1).digest()[:16]
            frame = frame[:81] + mic + frame[97:]
        return frame

    SNAP = lambda ethertype: b'\xaa\xaa\x03\x00\x00\x00' + struct.pack('!H', ethertype)

    # ---------- frame helpers ----------
    pkts = []
    def emit(t, frame, dbm):
        p = RadioTap(present='Flags+Rate+Channel+dBm_AntSignal', Flags=0, Rate=2, ChannelFrequency=2462,
                     ChannelFlags=0x00a0, dBm_AntSignal=dbm + random.randint(-2, 2)) / frame
        p.time = t
        pkts.append(p)
    SIG = {AP: -41, V1: -55, V2: -63}
    seqs = {}
    def sc(m):
        seqs[m] = (seqs.get(m, random.randint(0, 3000)) + 1) % 4096
        return seqs[m] << 4
    def ack(t, ra):
        emit(t + 0.00004, Dot11(type=1, subtype=13, addr1=ra), -50)

    def mgmt(t, sub, a1, a2, body):
        emit(t, Dot11(type=0, subtype=sub, addr1=a1, addr2=a2, addr3=AP, SC=sc(a2)) / body, SIG[a2])
        if a1 != 'ff:ff:ff:ff:ff:ff':
            ack(t, a2)

    pn = {}
    def data(t, src, dst, payload, key, ds, rts=False, keyid=0):
        """One 802.11 data frame. ds='to' (station -> AP) or 'from' (AP -> station). Encrypts with CCMP."""
        if ds == 'to':
            a1, a2, a3, fc = AP, src, dst, 0x01
        else:
            a1, a2, a3, fc = dst, AP, src, 0x02
        tx = a2
        pn[(tx, a1)] = pn.get((tx, a1), 0) + 1
        p = pn[(tx, a1)]
        seq = sc(tx)
        hdr = bytes([0x08, fc | 0x40]) + struct.pack('<H', 0) + mac(a1) + mac(a2) + mac(a3) + struct.pack('<H', seq)
        aad = bytes([0x08, fc | 0x40]) + mac(a1) + mac(a2) + mac(a3) + struct.pack('<H', seq & 0x000f)
        pnb = p.to_bytes(6, 'big')
        nonce = b'\x00' + mac(a2) + pnb
        ccmp_hdr = bytes([pnb[5], pnb[4], 0, 0x20 | (keyid << 6), pnb[3], pnb[2], pnb[1], pnb[0]])
        enc = AESCCM(key, tag_length=8).encrypt(nonce, payload, aad)
        if rts:
            emit(t - 0.0004, Dot11(type=1, subtype=11, addr1=a1, addr2=a2), SIG[a2])
            emit(t - 0.0002, Dot11(type=1, subtype=12, addr1=a2), SIG[a1] if a1 in SIG else -50)
        emit(t, Dot11(hdr) / (ccmp_hdr + enc), SIG[tx])
        if a1 != 'ff:ff:ff:ff:ff:ff':                         # group-addressed frames are never ACKed
            ack(t, tx)

    def eapol_frame(t, src, dst, eap, ds):
        fc = 0x01 if ds == 'to' else 0x02
        a1, a2, a3 = (AP, src, AP) if ds == 'to' else (dst, AP, AP)
        hdr = bytes([0x08, fc]) + struct.pack('<H', 0) + mac(a1) + mac(a2) + mac(a3) + struct.pack('<H', sc(a2))
        emit(t, Dot11(hdr) / (SNAP(0x888e) + eap), SIG[a2])
        ack(t, a2)

    def ies():
        return (Dot11Elt(ID='SSID', info=SSID) / Dot11EltRates(rates=[0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24]) /
                Dot11EltDSSSet(channel=11) / Dot11Elt(ID=48, info=RSN_IE[2:]))

    def join(t, sta):
        """Probe, open authentication, association, 4-way handshake. Returns (TK, end time)."""
        mgmt(t, 4, AP, sta, Dot11ProbeReq() / Dot11Elt(ID='SSID', info=SSID) / Dot11EltRates(rates=[0x82, 0x84, 0x8b, 0x96]))
        mgmt(t + 0.002, 5, sta, AP, Dot11ProbeResp(timestamp=TSF0 + int((t - T0) * 1e6), beacon_interval=100, cap='ESS+privacy') / ies())
        mgmt(t + 0.010, 11, AP, sta, Dot11Auth(algo=0, seqnum=1, status=0))
        mgmt(t + 0.012, 11, sta, AP, Dot11Auth(algo=0, seqnum=2, status=0))
        mgmt(t + 0.020, 0, AP, sta, Dot11AssoReq(cap='ESS+privacy', listen_interval=10) / Dot11Elt(ID='SSID', info=SSID) /
             Dot11EltRates(rates=[0x82, 0x84, 0x8b, 0x96]) / Dot11Elt(ID=48, info=RSN_IE[2:]))
        mgmt(t + 0.023, 1, sta, AP, Dot11AssoResp(cap='ESS+privacy', status=0, AID=random.randint(1, 20)) /
             Dot11EltRates(rates=[0x82, 0x84, 0x8b, 0x96]))
        anonce = bytes(random.getrandbits(8) for _ in range(32))
        snonce = bytes(random.getrandbits(8) for _ in range(32))
        kck, kek, tk = ptk(AP, sta, anonce, snonce)
        eapol_frame(t + 0.030, AP, sta, eapol_key(0x008a, 1, anonce), 'from')
        eapol_frame(t + 0.034, sta, AP, eapol_key(0x010a, 1, snonce, kck, RSN_IE), 'to')
        kd = RSN_IE + bytes([0xdd, 22, 0x00, 0x0f, 0xac, 0x01, 0x01, 0x00]) + GTK
        kd += b'\xdd' + b'\0' * ((8 - (len(kd) + 1) % 8) % 8)
        eapol_frame(t + 0.038, AP, sta, eapol_key(0x13ca, 2, anonce, kck, aes_key_wrap(kek, kd)), 'from')
        eapol_frame(t + 0.042, sta, AP, eapol_key(0x030a, 2, b'\0' * 32, kck), 'to')
        return tk, t + 0.05

    # ---------- the capture ----------
    t = T0
    while t < T0 + 40:                                         # beacons
        emit(t, Dot11(type=0, subtype=8, addr1='ff:ff:ff:ff:ff:ff', addr2=AP, addr3=AP, SC=sc(AP)) /
             Dot11Beacon(timestamp=TSF0 + int((t - T0) * 1e6), beacon_interval=100, cap='ESS+privacy') / ies(), SIG[AP])
        t += 0.1024

    TK = {}
    TK[V2], _ = join(T0 + 2.31, V2)
    TK[V1], t = join(T0 + 10.52, V1)

    L = lambda pkt: SNAP(0x0800) + raw(pkt)
    # V1 asks who 10.66.0.1 is, then opens the "login page" on the AP itself
    t += 0.3
    data(t, V1, 'ff:ff:ff:ff:ff:ff', SNAP(0x0806) + raw(ARP(op=1, hwsrc=V1, psrc=IP_V1, pdst=IP_AP)), TK[V1], 'to')
    # the AP repeats the broadcast to every station, encrypted with the group key (GTK, key ID 1)
    data(t + 0.0012, V1, 'ff:ff:ff:ff:ff:ff', SNAP(0x0806) + raw(ARP(op=1, hwsrc=V1, psrc=IP_V1, pdst=IP_AP)), GTK, 'from', keyid=1)
    data(t + 0.003, AP, V1, SNAP(0x0806) + raw(ARP(op=2, hwsrc=AP, psrc=IP_AP, hwdst=V1, pdst=IP_V1)), TK[V1], 'from')
    sp, s, a = 51022, 1000, 9000
    def tcp(t, flags, payload=b'', up=True, rts=False):
        global s, a
        if up:
            pkt = IP(src=IP_V1, dst=IP_AP, id=random.randint(1, 65535)) / TCP(sport=sp, dport=80, flags=flags, seq=s, ack=a if 'A' in flags else 0, window=64240) / payload
            data(t, V1, AP, L(pkt), TK[V1], 'to')
            s += len(payload) + (1 if 'S' in flags or 'F' in flags else 0)
        else:
            pkt = IP(src=IP_AP, dst=IP_V1, id=random.randint(1, 65535)) / TCP(sport=80, dport=sp, flags=flags, seq=a, ack=s, window=64240) / payload
            data(t, AP, V1, L(pkt), TK[V1], 'from', rts=rts)
            a += len(payload) + (1 if 'S' in flags or 'F' in flags else 0)
    t += 0.5
    tcp(t, 'S'); tcp(t + 0.004, 'SA', up=False); tcp(t + 0.006, 'A')
    tcp(t + 0.010, 'PA', b'GET / HTTP/1.1\r\nHost: 10.66.0.1\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)\r\nAccept: text/html\r\n\r\n')
    page = ('<html><head><title>CORP-WiFi Sign-in</title></head><body><h2>CORP-WiFi</h2>'
            '<p>Network security update. Sign in again with your company account.</p>'
            '<form method="post" action="/login"><input name="username"><input name="password" type="password">'
            '<button>Sign in</button></form>' + '<!-- pad -->' * 40 + '</body></html>').encode()
    tcp(t + 0.016, 'PA', b'HTTP/1.1 200 OK\r\nServer: lighttpd\r\nContent-Type: text/html\r\nContent-Length: %d\r\n\r\n' % len(page) + page, up=False, rts=True)
    tcp(t + 0.020, 'A')
    t += 9.4                                                   # the user types for a few seconds
    body = b'username=dwkang&password=Sales%232026%21'
    tcp(t, 'PA', b'POST /login HTTP/1.1\r\nHost: 10.66.0.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n\r\n' % len(body) + body)
    tcp(t + 0.005, 'PA', b'HTTP/1.1 302 Found\r\nLocation: http://10.66.0.1/ok\r\nContent-Length: 0\r\n\r\n', up=False)
    tcp(t + 0.008, 'FA'); tcp(t + 0.010, 'FA', up=False); tcp(t + 0.012, 'A')

    # V1 pings V2 through the AP: each packet crosses the air twice
    t += 2.0
    for i in range(2):
        req = IP(src=IP_V1, dst=IP_V2) / ICMP(type=8, id=0x4401, seq=i + 1) / (b'abcdefghijklmnopqrstuvwabcdefghi')
        rep = IP(src=IP_V2, dst=IP_V1) / ICMP(type=0, id=0x4401, seq=i + 1) / (b'abcdefghijklmnopqrstuvwabcdefghi')
        data(t, V1, V2, L(req), TK[V1], 'to')
        data(t + 0.0015, V1, V2, L(req), TK[V2], 'from')
        data(t + 0.0040, V2, V1, L(rep), TK[V2], 'to')
        data(t + 0.0055, V2, V1, L(rep), TK[V1], 'from')
        t += 1.0

    pkts.sort(key=lambda p: p.time)
    w = PcapWriter(OUT + '/rogue-ch11_monitor.pcap', linktype=127, sync=True)
    for p in pkts:
        w.write(p)
    w.close()
    print(len(pkts), 'frames')
    ```

```sh
cd ~/lab46                    # put mk46.py and verify46.py here
python3 mk46.py data          # with a Python that has scapy and cryptography
md5sum data/*.pcap
capinfos data/rogue-ch11_monitor.pcap
```

**(Lab output)** Running it twice produced an identical file.

```text
476 frames
fb5a22d2ff03b9d18a763396d9dc6610  data/rogue-ch11_monitor.pcap
File type:           Wireshark/tcpdump/... - pcap
Number of packets:   476
Capture duration:    39.936025 seconds
First packet time:   2026-11-18 03:10:00.000000
Last packet time:    2026-11-18 03:10:39.936025
```

capinfos shows UTC. The capture started at 12:10 KST.

### 8.2 Counting frames by type { #frame-census }

```sh
tshark -r data/rogue-ch11_monitor.pcap -T fields -e wlan.fc.type -e wlan.fc.type_subtype -e _ws.col.Info \
  | awk -F'\t' '{split($3,a,","); print $1"\t"$2"\t"a[1]}' | sed -E 's/ +SN=.*//' | sort | uniq -c | sort -k3
```

**(Lab output)**

```text
      2 0	0x0000	Association Request
      2 0	0x0001	Association Response
      2 0	0x0004	Probe Request
      2 0	0x0005	Probe Response
    391 0	0x0008	Beacon frame
      4 0	0x000b	Authentication
      1 1	0x001b	Request-to-send
      1 1	0x001c	Clear-to-send
     41 1	0x001d	Acknowledgement
     22 2	0x0020	Data
      2 2	0x0020	Key (Message 1 of 4)
      2 2	0x0020	Key (Message 2 of 4)
      2 2	0x0020	Key (Message 3 of 4)
      2 2	0x0020	Key (Message 4 of 4)
```

- 391 of the 476 frames (82%) are **beacons**. One every 102.4 ms for 40 seconds works out exactly.
- Probe, authentication, association and handshake all come in **pairs**, so two stations joined.
- Wireshark labels EAPOL (the handshake) separately as `Key (Message n of 4)`, but as far as 802.11 is concerned these are **data frames** (type 2).
- There are only 22 data frames, all encrypted. We'll go through them one by one in the next section.
- There's only one RTS/CTS pair (frames 166 and 167). The AP exchanged "I'm sending / go ahead" just before sending a large data frame (frame 168, 956 bytes). The CTS carries only an RA, so its Source column is blank (`tshark -r data/rogue-ch11_monitor.pcap -Y 'frame.number>=166 && frame.number<=169'`).

```text
  166  11.385600 RaspberryPiF_5a:07:c3 (b8:27:eb:5a:07:c3) (TA) → 00:23:4a:11:22:33 (00:23:4a:11:22:33) (RA) 802.11 31 Request-to-send, Flags=........
  167  11.385800              → RaspberryPiF_5a:07:c3 (b8:27:eb:5a:07:c3) (RA) 802.11 25 Clear-to-send, Flags=........
  168  11.386000 RaspberryPiF_5a:07:c3 → 00:23:4a:11:22:33 802.11 956 Data, SN=536, FN=0, Flags=.p....F.
  169  11.386040              → RaspberryPiF_5a:07:c3 (b8:27:eb:5a:07:c3) (RA) 802.11 25 Acknowledgement, Flags=........
```

### 8.3 Reading the beacon's tags { #lab-beacon }

```sh
tshark -r data/rogue-ch11_monitor.pcap -Y 'frame.number==1' -O wlan.mgt
tshark -r data/rogue-ch11_monitor.pcap -Y 'frame.number<=2' -T fields -e frame.time_epoch -e wlan.fixed.timestamp
```

**(Lab output, excerpt)**

```text
    Fixed parameters (12 bytes)
        Timestamp: 10032400000
        Beacon Interval: 0.102400 [Seconds]
        Capabilities Information: 0x0011
            .... .... .... ...1 = ESS capabilities: Transmitter is an AP
            .... .... ...1 .... = Privacy: Data confidentiality required
    Tagged parameters (46 bytes)
        Tag: SSID parameter set: "CORP-WiFi"
        Tag: Supported Rates 1(B), 2(B), 5.5(B), 11(B), 6, 9, 12, 18, [Mbit/sec]
        Tag: DS Parameter set: Current Channel: 11
        Tag: RSN Information
            Group Cipher Suite: 00:0f:ac (Ieee 802.11) AES (CCM)
            Pairwise Cipher Suite List 00:0f:ac (Ieee 802.11) AES (CCM)
            Auth Key Management (AKM) List 00:0f:ac (Ieee 802.11) PSK
            RSN Capabilities: 0x0000

1794971400.000000000	10032400000
1794971400.102400000	10032502400
```

- RSN tag: CCMP cipher, **PSK** key management, and RSN Capabilities `0x0000`, so **PMF is neither supported nor required.** This AP is wide open to forged deauthentication (lesson 4.7).
- The Privacy bit in the capability information and the RSN tag together say "WPA2". The Privacy bit on its own can't distinguish it from WEP.
- The **timestamp (TSF)** of `10032400000` µs is about 2 hours, 47 minutes and 12 seconds. So this AP's radio came on that long before 12:10, **around 09:22 KST**. That suggests someone plugged the device in around the start of the working day, a hypothesis you can test against door access records and CCTV. TSF can be reset on some devices, so treat it as **a starting point for a hypothesis**, not a conclusion.

### 8.4 One station's join sequence { #lab-join }

```sh
tshark -r data/rogue-ch11_monitor.pcap -Y 'wlan.addr==00:23:4a:11:22:33 && frame.number < 148'
```

**(Lab output)**

```text
  124  10.520000 00:23:4a:11:22:33 → RaspberryPiF_5a:07:c3 802.11 56 Probe Request, SN=237, FN=0, Flags=........, SSID="CORP-WiFi"
  125  10.520040              → 00:23:4a:11:22:33 (00:23:4a:11:22:33) (RA) 802.11 25 Acknowledgement, Flags=........
  126  10.522000 RaspberryPiF_5a:07:c3 → 00:23:4a:11:22:33 802.11 97 Probe Response, SN=528, FN=0, Flags=........, BI=100, SSID="CORP-WiFi"
  128  10.530000 00:23:4a:11:22:33 → RaspberryPiF_5a:07:c3 802.11 45 Authentication, SN=238, FN=0, Flags=........
  129  10.530040              → 00:23:4a:11:22:33 (00:23:4a:11:22:33) (RA) 802.11 25 Acknowledgement, Flags=........
  130  10.532000 RaspberryPiF_5a:07:c3 → 00:23:4a:11:22:33 802.11 45 Authentication, SN=529, FN=0, Flags=........
  132  10.540000 00:23:4a:11:22:33 → RaspberryPiF_5a:07:c3 802.11 82 Association Request, SN=239, FN=0, Flags=........, SSID="CORP-WiFi"
  133  10.540040              → 00:23:4a:11:22:33 (00:23:4a:11:22:33) (RA) 802.11 25 Acknowledgement, Flags=........
  134  10.543000 RaspberryPiF_5a:07:c3 → 00:23:4a:11:22:33 802.11 51 Association Response, SN=530, FN=0, Flags=........
  137  10.550000 RaspberryPiF_5a:07:c3 → 00:23:4a:11:22:33 EAPOL 146 Key (Message 1 of 4)
  139  10.554000 00:23:4a:11:22:33 → RaspberryPiF_5a:07:c3 EAPOL 168 Key (Message 2 of 4)
  140  10.554040              → 00:23:4a:11:22:33 (00:23:4a:11:22:33) (RA) 802.11 25 Acknowledgement, Flags=........
  141  10.558000 RaspberryPiF_5a:07:c3 → 00:23:4a:11:22:33 EAPOL 202 Key (Message 3 of 4)
  143  10.562000 00:23:4a:11:22:33 → RaspberryPiF_5a:07:c3 EAPOL 146 Key (Message 4 of 4)
  144  10.562040              → 00:23:4a:11:22:33 (00:23:4a:11:22:33) (RA) 802.11 25 Acknowledgement, Flags=........
```

- The order is **probe → authentication (open, two frames) → association request and response → EAPOL M1 to M4**, taking **42 ms** in total.
- ACKs such as frames 125 and 129 carry **only the receiver address (RA)**. These are the AP's ACKs to frames V1 sent, so the RA is V1. The ACKs to frames the AP sent (frames 126, 130 and so on) have the AP as RA, so this filter doesn't catch them (frames 127 and 131).
- "Authentication" here is 802.11 **open authentication**, a formality. The real passphrase check happens in the 4-way handshake.
- A handshake that completes through M4 means **V1 entered the correct passphrase**. With a wrong one, the AP rejects M2 at the MIC check and no M3 is sent.

### 8.5 Looking at data frames without the key { #lab-no-key }

```sh
tshark -r data/rogue-ch11_monitor.pcap -Y 'wlan.fc.type==2 && !eapol' -T fields \
  -e frame.number -e frame.time_relative -e wlan.fc.ds -e wlan.ta -e wlan.ra -e frame.len -e _ws.col.Info
```

**(Lab output, times trimmed to three decimal places)**

```text
148	10.870	0x01	00:23:4a:11:22:33	b8:27:eb:5a:07:c3	91	Data, SN=242, FN=0, Flags=.p.....T
150	10.871	0x02	b8:27:eb:5a:07:c3	ff:ff:ff:ff:ff:ff	91	Data, SN=533, FN=0, Flags=.p....F.
151	10.873	0x02	b8:27:eb:5a:07:c3	00:23:4a:11:22:33	91	Data, SN=534, FN=0, Flags=.p....F.
158	11.370	0x01	00:23:4a:11:22:33	b8:27:eb:5a:07:c3	103	Data, SN=243, FN=0, Flags=.p.....T
160	11.374	0x02	b8:27:eb:5a:07:c3	00:23:4a:11:22:33	103	Data, SN=535, FN=0, Flags=.p....F.
162	11.376	0x01	00:23:4a:11:22:33	b8:27:eb:5a:07:c3	103	Data, SN=244, FN=0, Flags=.p.....T
164	11.380	0x01	00:23:4a:11:22:33	b8:27:eb:5a:07:c3	212	Data, SN=245, FN=0, Flags=.p.....T
168	11.386	0x02	b8:27:eb:5a:07:c3	00:23:4a:11:22:33	956	Data, SN=536, FN=0, Flags=.p....F.
170	11.390	0x01	00:23:4a:11:22:33	b8:27:eb:5a:07:c3	103	Data, SN=246, FN=0, Flags=.p.....T
263	20.770	0x01	00:23:4a:11:22:33	b8:27:eb:5a:07:c3	253	Data, SN=247, FN=0, Flags=.p.....T
265	20.775	0x02	b8:27:eb:5a:07:c3	00:23:4a:11:22:33	175	Data, SN=537, FN=0, Flags=.p....F.
267	20.778	0x01	00:23:4a:11:22:33	b8:27:eb:5a:07:c3	103	Data, SN=248, FN=0, Flags=.p.....T
269	20.780	0x02	b8:27:eb:5a:07:c3	00:23:4a:11:22:33	103	Data, SN=538, FN=0, Flags=.p....F.
271	20.782	0x01	00:23:4a:11:22:33	b8:27:eb:5a:07:c3	103	Data, SN=249, FN=0, Flags=.p.....T
293	22.770	0x01	00:23:4a:11:22:33	b8:27:eb:5a:07:c3	123	Data, SN=250, FN=0, Flags=.p.....T
295	22.771	0x02	b8:27:eb:5a:07:c3	00:23:4a:55:66:77	123	Data, SN=539, FN=0, Flags=.p....F.
297	22.774	0x01	00:23:4a:55:66:77	b8:27:eb:5a:07:c3	123	Data, SN=2582, FN=0, Flags=.p.....T
299	22.775	0x02	b8:27:eb:5a:07:c3	00:23:4a:11:22:33	123	Data, SN=540, FN=0, Flags=.p....F.
311	23.770	0x01	00:23:4a:11:22:33	b8:27:eb:5a:07:c3	123	Data, SN=251, FN=0, Flags=.p.....T
313	23.771	0x02	b8:27:eb:5a:07:c3	00:23:4a:55:66:77	123	Data, SN=541, FN=0, Flags=.p....F.
315	23.774	0x01	00:23:4a:55:66:77	b8:27:eb:5a:07:c3	123	Data, SN=2583, FN=0, Flags=.p.....T
317	23.775	0x02	b8:27:eb:5a:07:c3	00:23:4a:11:22:33	123	Data, SN=542, FN=0, Flags=.p....F.
```

Even without the key, you can say this much.

- **Frames 148 to 151**: the AP **rebroadcast** a frame V1 sent (frame 150, RA `ff:ff:ff:ff:ff:ff`, no ACK), then replied to V1 straight away. A broadcast and its reply right after joining is most likely **an ARP request and reply**.
- **Frames 158 to 170**: three small frames (103 bytes) go back and forth, then **V1 sends 212 bytes and the AP answers with 956**. That looks like a TCP handshake followed by a request and response, roughly one web page. The other end could be **the AP itself** or something beyond it; even without the key, Address 3 (DA) tells you which (next section).
- **About 9.4 seconds later, frame 263**: V1 sends 253 bytes, the AP replies with 175, and the connection closes. That looks like someone reading the page and **submitting something they typed**.
- **Frames 293 to 317**: four frames of the same size (123 bytes), twice, a second apart. The order V1 → AP → V2 → AP → V1 means **V1 and V2 exchanged a request and reply through the AP** (like a ping). On the air, one round trip shows up as **four frames**.

### 8.6 Decrypting and looking again { #lab-decrypt }

```sh
K=(-o wlan.enable_decryption:TRUE -o 'uat:80211_keys:"wpa-pwd","Welcome2CorpWiFi:CORP-WiFi"')
tshark -r data/rogue-ch11_monitor.pcap "${K[@]}" -Y 'wlan.fc.type==2 && !eapol' -T fields \
  -e frame.number -e wlan.fc.ds -e ip.src -e ip.dst -e _ws.col.Protocol -e _ws.col.Info
tshark -r data/rogue-ch11_monitor.pcap "${K[@]}" -Y 'urlencoded-form' -T fields \
  -e frame.number -e http.request.uri -e urlencoded-form.key -e urlencoded-form.value
```

**(Lab output)**

```text
148	0x01			ARP	Who has 10.66.0.1? Tell 10.66.0.23
150	0x02			ARP	Who has 10.66.0.1? Tell 10.66.0.23
151	0x02			ARP	10.66.0.1 is at b8:27:eb:5a:07:c3
158	0x01	10.66.0.23	10.66.0.1	TCP	51022 → 80 [SYN] Seq=0 Win=64240 Len=0
160	0x02	10.66.0.1	10.66.0.23	TCP	80 → 51022 [SYN, ACK] Seq=0 Ack=1 Win=64240 Len=0
162	0x01	10.66.0.23	10.66.0.1	TCP	51022 → 80 [ACK] Seq=1 Ack=1 Win=64240 Len=0
164	0x01	10.66.0.23	10.66.0.1	HTTP	GET / HTTP/1.1 
168	0x02	10.66.0.1	10.66.0.23	HTTP	HTTP/1.1 200 OK  (text/html)
170	0x01	10.66.0.23	10.66.0.1	TCP	51022 → 80 [ACK] Seq=110 Ack=854 Win=64240 Len=0
263	0x01	10.66.0.23	10.66.0.1	HTTP	POST /login HTTP/1.1  (application/x-www-form-urlencoded)
265	0x02	10.66.0.1	10.66.0.23	HTTP	HTTP/1.1 302 Found 
267	0x01	10.66.0.23	10.66.0.1	TCP	51022 → 80 [FIN, ACK] Seq=260 Ack=926 Win=64240 Len=0
269	0x02	10.66.0.1	10.66.0.23	TCP	80 → 51022 [FIN, ACK] Seq=926 Ack=261 Win=64240 Len=0
271	0x01	10.66.0.23	10.66.0.1	TCP	51022 → 80 [ACK] Seq=261 Ack=927 Win=64240 Len=0
293	0x01	10.66.0.23	10.66.0.24	ICMP	Echo (ping) request  id=0x4401, seq=1/256, ttl=64
295	0x02	10.66.0.23	10.66.0.24	ICMP	Echo (ping) request  id=0x4401, seq=1/256, ttl=64
297	0x01	10.66.0.24	10.66.0.23	ICMP	Echo (ping) reply    id=0x4401, seq=1/256, ttl=64 (request in 295)
299	0x02	10.66.0.24	10.66.0.23	ICMP	Echo (ping) reply    id=0x4401, seq=1/256, ttl=64
311	0x01	10.66.0.23	10.66.0.24	ICMP	Echo (ping) request  id=0x4401, seq=2/512, ttl=64
313	0x02	10.66.0.23	10.66.0.24	ICMP	Echo (ping) request  id=0x4401, seq=2/512, ttl=64
315	0x01	10.66.0.24	10.66.0.23	ICMP	Echo (ping) reply    id=0x4401, seq=2/512, ttl=64 (request in 313)
317	0x02	10.66.0.24	10.66.0.23	ICMP	Echo (ping) reply    id=0x4401, seq=2/512, ttl=64

263	/login	username,password	dwkang,Sales#2026!
```

Every guess in section 8.5 was right.

- The broadcast in frame 150 decrypted too. That frame isn't encrypted with V1's key but with the **group key (GTK)**, which is delivered in handshake message M3, so Wireshark picked it up there.
- The web page was the "CORP-WiFi Sign-in" page served by **the AP itself** (10.66.0.1), and V1's user entered a **work account**, `dwkang`, and its password (frame 263). Harvesting those was the rogue AP's purpose from the start.
- The ping request and reply each appear **twice** (293/295, 297/299). The second line isn't a retransmission; it's **a different leg**.

Let's confirm with the address fields.

```sh
tshark -r data/rogue-ch11_monitor.pcap "${K[@]}" -Y 'http || icmp || arp' -T fields \
  -e frame.number -e wlan.fc.ds -e wlan.ra -e wlan.ta -e wlan.da -e wlan.sa -e wlan.bssid -e _ws.col.Info
```

**(Lab output, excerpt)**

```text
150	0x02	ff:ff:ff:ff:ff:ff	b8:27:eb:5a:07:c3	ff:ff:ff:ff:ff:ff	00:23:4a:11:22:33	b8:27:eb:5a:07:c3	Who has 10.66.0.1? Tell 10.66.0.23
164	0x01	b8:27:eb:5a:07:c3	00:23:4a:11:22:33	b8:27:eb:5a:07:c3	00:23:4a:11:22:33	b8:27:eb:5a:07:c3	GET / HTTP/1.1 
168	0x02	00:23:4a:11:22:33	b8:27:eb:5a:07:c3	00:23:4a:11:22:33	b8:27:eb:5a:07:c3	b8:27:eb:5a:07:c3	HTTP/1.1 200 OK  (text/html)
293	0x01	b8:27:eb:5a:07:c3	00:23:4a:11:22:33	00:23:4a:55:66:77	00:23:4a:11:22:33	b8:27:eb:5a:07:c3	Echo (ping) request  id=0x4401, seq=1/256, ttl=64
295	0x02	00:23:4a:55:66:77	b8:27:eb:5a:07:c3	00:23:4a:55:66:77	00:23:4a:11:22:33	b8:27:eb:5a:07:c3	Echo (ping) request  id=0x4401, seq=1/256, ttl=64
```

(Column order: number, ds, RA, TA, DA, SA, BSSID)

- **Frame 164 (ToDS)**: RA and DA are both the AP. The destination is the AP itself, so **the same MAC sits in two fields**. Even without the key, this frame's DA (Address 3) is in clear text, so this is how you answer section 8.5's "is the other end the AP itself?".
- **Frame 168 (FromDS)**: TA, SA and BSSID are all the AP.
- **Frames 293 and 295**: SA is V1 and DA is V2 in both (the ends are the same). Only RA/TA differ: 293 is the V1 → AP leg and 295 is the AP → V2 leg. The TTL in the IP header is 64 in both, too. The AP acts as **a bridge, not a router**, so it doesn't decrement the TTL.

### 8.7 Checking the keys by hand { #lab-verify }

Let's see for ourselves what Wireshark is doing. verify46.py pulls the nonces out of one station's handshake, derives PMK → PTK, checks **whether the MIC in M2 matches**, then decrypts that station's data frames with CCMP.

??? example "verify46.py (derives keys from a handshake; needs scapy and cryptography)"
    ```python
    #!/usr/bin/env python3
    """verify46.py (lab 4.6): rebuild the WPA2-PSK keys by hand from one station's 4-way handshake,
    check the MIC of message 2, then decrypt that station's CCMP data frames.
    Usage: python3 verify46.py CAPTURE PASSPHRASE SSID STATION_MAC   (needs scapy and cryptography)"""
    import sys, hmac, hashlib, struct
    from cryptography.hazmat.primitives.ciphers.aead import AESCCM
    from scapy.all import rdpcap, Dot11

    cap, passphrase, ssid, sta = sys.argv[1], sys.argv[2].encode(), sys.argv[3].encode(), sys.argv[4].lower()
    mac = lambda m: bytes.fromhex(m.replace(':', ''))

    def prf(key, label, data, nbytes):
        out, i = b'', 0
        while len(out) < nbytes:
            out += hmac.new(key, label + b'\x00' + data + bytes([i]), hashlib.sha1).digest()
            i += 1
        return out[:nbytes]

    # 1) collect EAPOL-Key frames of this station (LLC/SNAP ethertype 0x888e)
    eapol = []
    frames = rdpcap(cap)
    for n, p in enumerate(frames, 1):
        d = p[Dot11]
        if d.type == 2 and sta in (d.addr1, d.addr2):
            body = bytes(d.payload)
            if body[6:8] == b'\x88\x8e':
                eapol.append((n, d, body[8:]))
    (n1, d1, m1), (n2, d2, m2) = eapol[0], eapol[1]
    ap = d1.addr2
    info1, info2 = struct.unpack('!H', m1[5:7])[0], struct.unpack('!H', m2[5:7])[0]
    print(f'M1 frame {n1}: key info 0x{info1:04x}, M2 frame {n2}: key info 0x{info2:04x}, AP {ap}')
    anonce, snonce = m1[17:49], m2[17:49]

    # 2) PSK -> PMK -> PTK (KCK | KEK | TK)
    pmk = hashlib.pbkdf2_hmac('sha1', passphrase, ssid, 4096, 32)
    a, s = mac(ap), mac(sta)
    ptk = prf(pmk, b'Pairwise key expansion',
              min(a, s) + max(a, s) + min(anonce, snonce) + max(anonce, snonce), 48)
    kck, kek, tk = ptk[:16], ptk[16:32], ptk[32:48]
    print('PMK', pmk.hex())
    print('KCK', kck.hex(), ' TK', tk.hex())

    # 3) the MIC in M2 is HMAC-SHA1(KCK, whole EAPOL frame with the MIC field zeroed)[:16]
    mic = m2[81:97]
    calc = hmac.new(kck, m2[:81] + b'\0' * 16 + m2[97:], hashlib.sha1).digest()[:16]
    print('M2 MIC in frame', mic.hex(), '| calculated', calc.hex(), '|', 'MATCH' if mic == calc else 'NO MATCH (wrong passphrase?)')
    if mic != calc:
        sys.exit(1)

    # 4) decrypt this station's unicast CCMP frames (protected bit set, not group-addressed)
    for n, p in enumerate(frames, 1):
        d = p[Dot11]
        raw = bytes(d)
        if d.type != 2 or not raw[1] & 0x40 or d.addr1 == 'ff:ff:ff:ff:ff:ff' or sta not in (d.addr1, d.addr2):
            continue
        fc, a1, a2, a3, sc = raw[0:2], raw[4:10], raw[10:16], raw[16:22], raw[22:24]
        h = raw[24:32]                                         # CCMP header: PN0 PN1 rsvd keyid PN2 PN3 PN4 PN5
        pn = bytes([h[7], h[6], h[5], h[4], h[1], h[0]])
        nonce = b'\x00' + a2 + pn                              # priority 0 (non-QoS) + transmitter + PN
        aad = bytes([fc[0] & 0x8f, fc[1] & 0xc7]) + a1 + a2 + a3 + bytes([sc[0] & 0x0f, 0])
        try:
            plain = AESCCM(tk, tag_length=8).decrypt(nonce, raw[32:], aad)
        except Exception:
            print(f'{n:4} decrypt failed')
            continue
        ds = {1: 'ToDS  ', 2: 'FromDS'}[raw[1] & 3]
        ethertype = plain[6:8].hex()
        text = plain[8 + 40:8 + 90].split(b'\r\n')[0] if ethertype == '0800' and plain[8 + 9] == 6 else b''
        print(f'{n:4} {ds} PN={int.from_bytes(pn, "big"):<3} ethertype 0x{ethertype} {len(plain) - 8:4} bytes  {text.decode(errors="replace")}')
    ```

```sh
python3 verify46.py data/rogue-ch11_monitor.pcap Welcome2CorpWiFi CORP-WiFi 00:23:4a:11:22:33
python3 verify46.py data/rogue-ch11_monitor.pcap Welcome2Corp CORP-WiFi 00:23:4a:11:22:33   # wrong passphrase
```

**(Lab output)**

```text
M1 frame 137: key info 0x008a, M2 frame 139: key info 0x010a, AP b8:27:eb:5a:07:c3
PMK bad41d26404650217cc847fa5b2b37337328a1192898ab305c5f11c6e03b1959
KCK 1e4c565d8b567cbf3c6cfbe594443c64  TK e07246dbe453e8dea30c40b81dcc8e5e
M2 MIC in frame 4359f8d53bce4aac29c1be5779d572ae | calculated 4359f8d53bce4aac29c1be5779d572ae | MATCH
 148 ToDS   PN=1   ethertype 0x0806   28 bytes  
 151 FromDS PN=1   ethertype 0x0806   28 bytes  
 158 ToDS   PN=2   ethertype 0x0800   40 bytes  
 160 FromDS PN=2   ethertype 0x0800   40 bytes  
 162 ToDS   PN=3   ethertype 0x0800   40 bytes  
 164 ToDS   PN=4   ethertype 0x0800  149 bytes  GET / HTTP/1.1
 168 FromDS PN=3   ethertype 0x0800  893 bytes  HTTP/1.1 200 OK
 170 ToDS   PN=5   ethertype 0x0800   40 bytes  
 263 ToDS   PN=6   ethertype 0x0800  190 bytes  POST /login HTTP/1.1
 265 FromDS PN=4   ethertype 0x0800  112 bytes  HTTP/1.1 302 Found
 267 ToDS   PN=7   ethertype 0x0800   40 bytes  
 269 FromDS PN=5   ethertype 0x0800   40 bytes  
 271 ToDS   PN=8   ethertype 0x0800   40 bytes  
 293 ToDS   PN=9   ethertype 0x0800   60 bytes  
 299 FromDS PN=6   ethertype 0x0800   60 bytes  
 311 ToDS   PN=10  ethertype 0x0800   60 bytes  
 317 FromDS PN=7   ethertype 0x0800   60 bytes  

M1 frame 137: key info 0x008a, M2 frame 139: key info 0x010a, AP b8:27:eb:5a:07:c3
PMK 8a8b03c32e00557d5063fa4c351858ef2224558ccd753659cbb79b377caf5286
KCK 87eeca83cafef84cf100930c5cdf19d5  TK c42bfa803adb725ccea0838203f558c1
M2 MIC in frame 4359f8d53bce4aac29c1be5779d572ae | calculated d173b7cc4e052d836d1c2f2f94625233 | NO MATCH (wrong passphrase?)
```

- The MIC computed from the seized passphrase **matches** the MIC in the capture. That's independent confirmation that the passphrase in the device's configuration file is the one **actually in use at that time**. A wrong passphrase gives a MIC that doesn't match. This same check is what attackers use when guessing passphrases (lesson 4.7).
- V1's TK only decrypts unicast frames V1 sent or received. Frames 295 and 297 (the AP ↔ V2 legs) are encrypted with **V2's TK**, so they aren't listed. The broadcast in frame 150 is encrypted with the GTK, so it's missing too.
- The **PN** counts up from 1 separately for each transmitter (V1 → AP runs 1 to 10, AP → V1 runs 1 to 7). If the PN goes backwards or repeats under the same key, suspect a replay or key reinstallation (lesson 4.7).

### 8.8 [Caution] When you miss the handshake { #lab-missing-handshake }

What if the sensor had been switched on **after** V1 joined? Let's check with a copy of the capture that has V1's handshake (frames 136 to 145) removed.

```sh
editcap -r data/rogue-ch11_monitor.pcap nohs.pcap 1-136 146-476
tshark -r nohs.pcap "${K[@]}" -Y 'wlan.fc.type==2 && !eapol' -T fields \
  -e frame.number -e wlan.fc.ds -e wlan.ta -e wlan.ra -e _ws.col.Protocol -e _ws.col.Info
```

**(Lab output, excerpt)** (frame numbers have shifted up by the number removed)

```text
139	0x01	00:23:4a:11:22:33	b8:27:eb:5a:07:c3	802.11	Data, SN=242, FN=0, Flags=.p.....T
141	0x02	b8:27:eb:5a:07:c3	ff:ff:ff:ff:ff:ff	ARP	Who has 10.66.0.1? Tell 10.66.0.23
142	0x02	b8:27:eb:5a:07:c3	00:23:4a:11:22:33	802.11	Data, SN=534, FN=0, Flags=.p....F.
 …
254	0x01	00:23:4a:11:22:33	b8:27:eb:5a:07:c3	802.11	Data, SN=247, FN=0, Flags=.p.....T
 …
284	0x01	00:23:4a:11:22:33	b8:27:eb:5a:07:c3	802.11	Data, SN=250, FN=0, Flags=.p.....T
286	0x02	b8:27:eb:5a:07:c3	00:23:4a:55:66:77	ICMP	Echo (ping) request  id=0x4401, seq=1/256, ttl=64
288	0x01	00:23:4a:55:66:77	b8:27:eb:5a:07:c3	ICMP	Echo (ping) reply    id=0x4401, seq=1/256, ttl=64 (request in 286)
290	0x02	b8:27:eb:5a:07:c3	00:23:4a:11:22:33	802.11	Data, SN=540, FN=0, Flags=.p....F.
```

- Even with the right passphrase, **not a single frame V1 sent or received decrypts.** The POST carrying the login details (frame 254) stays as plain `Data`.
- On the other hand, **V2's legs** (frames 286 and 288) do decrypt, because V2's handshake is still in the capture.
- The broadcast in frame 141 decrypts as well. Every station shares the GTK, so **the GTK from V2's M3** decrypted the broadcast leg of the ARP V1 sent.
- The lesson: when capturing wireless evidence, capture **from the start of the association**, or wait for already-joined stations to reconnect (reboot, roaming). That's exactly why attackers forge deauthentication frames to force a reconnect (lesson 4.7). An investigator doing the same on a production network disrupts business, so always get approval first.

### 8.9 Decrypting to Ethernet for other tools { #lab-airdecap }

```sh
airdecap-ng -e CORP-WiFi -p Welcome2CorpWiFi data/rogue-ch11_monitor.pcap
tshark -r data/rogue-ch11_monitor-dec.pcap | sed -n '1,2p;14,17p'
```

**(Lab output, excerpt)**

```text
Total number of WPA data packets        22
Number of decrypted WPA  packets        21

    1   0.000000 00:23:4a:11:22:33 → Broadcast    ARP 57 Who has 10.66.0.1? Tell 10.66.0.23
    2   0.003000 RaspberryPiF_5a:07:c3 → 00:23:4a:11:22:33 ARP 57 10.66.0.1 is at b8:27:eb:5a:07:c3
   14  11.900000   10.66.0.23 → 10.66.0.24   ICMP 89 Echo (ping) request  id=0x4401, seq=1/256, ttl=64
   15  11.901500   10.66.0.23 → 10.66.0.24   ICMP 89 Echo (ping) request  id=0x4401, seq=1/256, ttl=64
   16  11.904000   10.66.0.24 → 10.66.0.23   ICMP 89 Echo (ping) reply    id=0x4401, seq=1/256, ttl=64 (request in 15)
   17  11.905500   10.66.0.24 → 10.66.0.23   ICMP 89 Echo (ping) reply    id=0x4401, seq=1/256, ttl=64
```

- The output file is an **Ethernet pcap**, so it goes straight into tools such as Zeek and NetworkMiner.
- But the 802.11 headers are gone, so the ping looks like **the same packet twice**. Without ToDS/FromDS, this file alone can't tell you why. Keep the original monitor-mode capture alongside it, and note the reason for the duplicates in your report.
- It decrypted only 21 of the 22. The missing one is the GTK-encrypted broadcast (frame 150); airdecap-ng 1.7 in this environment didn't decrypt that frame. Tools can give different results, so get into the habit of **reconciling the counts**.

## 9. Interpreting this in a real investigation { #in-practice }

- **Pulling the case together.** A rogue AP, apparently switched on around 09:22 KST, lured stations in with the "temporary password" on the noticeboard, then served a fake sign-in page to harvest work accounts. In the 40 seconds from 12:10, two laptops joined and the `dwkang` account was exposed. Reset that account's password straight away and review its sign-ins since the time of exposure.
- **Widening the scope.** A 40-second capture is a sample. Preserving and analysing the device itself (hostapd and dnsmasq logs, web server logs, stored form submissions) tells you every victim and the full time span. Look at the corporate wireless controller's rogue AP detections and the laptops' WLAN connection history (Windows WLAN-AutoConfig events) too.
- **Stations on the same network.** Stations joined to the rogue AP could talk to each other (the ping). Keep open the possibility that the attacker went after joined stations directly, and check those laptops.
- **Preserving evidence.** Record the original monitor-mode capture, the passphrase used for decryption and where it came from (configuration file path and hash), the decryption tool and version, and the hash of the decrypted output. Showing that the MIC matches, as in section 8.7, supports the claim that "this passphrase is the key for this capture".

## 10. 2026 supplement { #updates-2026 }

!!! info "[Supplement] WPA3 (SAE) can't be decrypted from the passphrase alone"
    With this lab's WPA2-PSK, the PMK is fixed by the passphrase and SSID, so the passphrase and handshake were enough to decrypt even after the fact. **WPA3-Personal (SAE)** creates a different PMK for every association (forward secrecy), so even with both the passphrase and the handshake you can't decrypt. The Wireshark wiki advises getting **that association's PMK** from the client or AP (for example, by running `wpa_supplicant` or `hostapd` with `-d -K` so it is logged). Even then, only traffic between that station and the AP decrypts. If the network under investigation is WPA3, the capture alone rarely shows content, and endpoint and AP records matter more.

!!! info "[Supplement] PMF is becoming the norm"
    PMF is **mandatory** on WPA3-only networks and in the 6 GHz band (lesson 4.5, section 8). On those networks, deauthentication and disassociation after association are protected, so forging a deauthentication to knock a station off is hard. As the list in section 3.1 shows, though, frames before association are still unprotected. **Beacon Protection**, which adds an integrity check to beacons, is also required for Wi-Fi 7 certification. In a capture, the MFPC/MFPR bits in RSN Capabilities tell you whether PMF is supported or required. This rogue AP showed `0x0000`.

!!! info "[Supplement] Wi-Fi 7 MLO and addresses"
    With Wi-Fi 7 (802.11be) MLO, one device uses several links (bands) at once, and there's an **MLD address** for the device as a whole as well as an address for each link. Frames on the air show link addresses, but key derivation may use the MLD addresses, and in 2025 the Wireshark Q&A site had a question about WPA3 decryption of MLO captures not working reliably, with a pointer to the related bug (20533). The address rules in section 6 still hold, but with captures from current gear, check once more whether an address is a link address or an MLD address.

## 11. Summary { #summary }

- 802.11 is a layer 2 format that replaces the Ethernet header. The type, subtype and flags in **Frame Control** define the frame, and Wireshark's `wlan.fc.type_subtype` lets you filter on them.
- **Management frames** are mostly clear text, showing join, leave and probe history and the network's security settings (RSN tag), and they're also the raw material for forgery attacks. Even PMF can't protect beacons, probes, authentication or association frames.
- **Control frames** (RTS, CTS, ACK) are clear-text frames that work per channel. CTS and ACK carry only the receiver address.
- Encryption of **data frames** is flagged only by the single Protected bit. Work out the security mode from the RSN tag.
- **ToDS/FromDS** decide what the address fields mean. Think in terms of RA/TA/DA/SA/BSSID rather than field numbers. Station-to-station traffic is captured **twice** as it passes through the AP, and traffic to or from the AP itself puts the same MAC in two fields.
- WPA2-PSK runs PSK → PMK → (handshake nonces) → PTK. You need **the passphrase and that station's handshake** to decrypt a station's traffic, and broadcasts decrypt with the GTK.
- What the lab showed: without the key, size, direction and order were enough to infer ARP, a web request, a form submission and a ping between stations; decrypting with the seized passphrase exposed the fake sign-in page and the leaked work account. Checking the MIC confirmed the passphrase, and the station whose handshake was missed didn't decrypt.

## Review questions { #review }

**Question 1. (Frame types)** A colleague says, "EAPOL frames are management frames, so let's filter with `wlan.fc.type==0`." Are they right?

??? success "Answer and explanation"
    No. As far as 802.11 is concerned, the 4-way handshake's EAPOL frames are **data frames** (type 2), with ethertype 0x888e in the LLC/SNAP header of the body. In section 8.2 of the lab, `Key (Message n of 4)` was counted under `0x0020` (data). Use the `eapol` filter.

**Question 2. (The protection bit)** An old tool labels every data frame in this capture as "WEP". How do you find out the real security mode?

??? success "Answer and explanation"
    The Protected bit only says "encrypted", not how. Look at the **RSN tag (48)** in a beacon or probe response. This AP used CCMP for the group and pairwise ciphers and PSK key management, i.e. WPA2-PSK. As supporting checks, the ExtIV bit in the security header (set for TKIP and CCMP, clear for WEP) and Wireshark's `CCMP parameters` display help too.

**Question 3. (Address fields)** In this frame, who is the final destination and who is the original source? `ToDS=0, FromDS=1, Address 1=00:23:4a:55:66:77, Address 2=b8:27:eb:5a:07:c3, Address 3=00:23:4a:11:22:33`

??? success "Answer and explanation"
    It's a FromDS (AP → station) frame, so Address 1 is the DA (= RA), Address 2 the BSSID (= TA) and Address 3 the SA. The final destination is V2 (`00:23:4a:55:66:77`), the original source is V1 (`00:23:4a:11:22:33`), and the AP is transmitting this leg. It has the same shape as frame 295 in the lab (the second leg of V1's ping request to V2).

**Question 4. (Duplicates)** You put the Ethernet pcap from airdecap-ng into Zeek, and every ping request and reply is logged twice. Can you write "there were packet retransmissions" in the report?

??? success "Answer and explanation"
    No. In a monitor-mode capture, station-to-station traffic crosses the air on two legs, **station → AP (ToDS)** and **AP → station (FromDS)**, and both get captured. airdecap-ng stripped the 802.11 headers, so the difference disappeared. Check `wlan.fc.ds` and RA/TA in the original capture, and tidy up during analysis by keeping one leg only (for example, using only `wlan.fc.ds==0x01`). A genuine retransmission shows the 802.11 **Retry flag** set or the same SN repeated.

**Question 5. (Conditions for decryption)** You know the passphrase for certain, yet one laptop's traffic won't decrypt. What are the likely causes, and what do you do?

??? success "Answer and explanation"
    Most likely **that laptop's 4-way handshake isn't in the capture**. The PTK includes that association's two nonces, so the passphrase alone isn't enough (section 8.8). The sensor may have been switched on after the station joined, or it was channel hopping and missed the handshake. Wait for the station to reconnect (reboot, roaming, waking from sleep) while capturing on a fixed channel, and check first with the `eapol` filter that the handshake is there. If the network is WPA3 (SAE), the passphrase and handshake still won't do; you need that association's PMK (section 10).

**Question 6. (TSF)** Can you write in the report, based on the beacon timestamp, "this device was installed at 09:22"?

??? success "Answer and explanation"
    Not as it stands. TSF often reflects the time since the radio came on, but if the device rebooted or the driver reset the timer, it may not match the installation time. Write it as **an inference with its basis**, such as "based on the beacon timestamp, the radio appears to have been on since about 09:22 KST", and confirm it against door access records, CCTV and the device's boot logs (`journalctl --list-boots` and so on).

**Question 7. (What the rogue AP was for)** Why did the attacker in this case bother to set up a PSK network and pin its passphrase to the noticeboard? Think about why they didn't build it as 802.1X like the corporate network.

??? success "Answer and explanation"
    Mimicking an 802.1X network takes an authentication server and certificates, and if the corporate laptops are set to validate the server certificate, the connection fails outright. A PSK network is easy to stand up on a single device, and if you "announce" the passphrase, users join of their own accord. Once they've joined, the AP is also the web server and gateway, so it could serve a sign-in page and collect work accounts. The "enter a password" prompt users reported in lesson 4.5 came from this PSK network too. The countermeasures are to lock the wireless profile on corporate devices so the corporate SSID allows **only 802.1X with server certificate validation**, and to teach staff that "the work Wi-Fi never asks for a password".

## References { #references }

- Tools used in the working environment: Python 3.13, scapy 2.8.0, cryptography 51.0.1, tshark, editcap and capinfos 4.2.2, airdecap-ng 1.7. Output obtained on the afternoon of 13 December 2026 (KST).
- Wireshark Wiki, [How to Decrypt 802.11](https://wiki.wireshark.org/HowToDecrypt802.11) (all four handshake messages; per-association PMK in WPA3). Checked 13 December 2026.
- Wireshark User's Guide, [IEEE 802.11 WLAN Decryption Keys](https://www.wireshark.org/docs/wsug_html_chunked/Ch80211Keys.html) (`wpa-pwd` and `wpa-psk` key formats). Checked 13 December 2026.
- Wireshark Q&A, [Is there known way to decrypt WiFi WPA3 with MLO](https://ask.wireshark.org/question/37237/is-there-known-way-to-decrypt-wifi-wpa3-with-mlo/) (July 2025, pointer to bug 20533). Checked 13 December 2026.
- In this series: [lesson 4.5](wireless-basics.md) (modes, BSS and ESS, hidden SSIDs), [lesson 4.4](lab-phishing-smtp.md) (phishing for account details), and the next lesson, 4.7 (deauthentication, rogue APs, passphrase guessing, key reinstallation attacks).

!!! note "About this page"
    A personal study note rewritten from a range of learning materials. The lab capture was generated with the scripts on this page, and the analysis output was produced first-hand in this environment. The case, names, addresses and passwords are hypothetical.
