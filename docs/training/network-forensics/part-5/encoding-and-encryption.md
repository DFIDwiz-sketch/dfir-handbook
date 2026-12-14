---
title: "5.1 — Encoding and encryption: Base64, XOR, symmetric and asymmetric ciphers, Diffie-Hellman and forward secrecy"
tags:
  - training
  - network-forensics
  - encryption
  - encoding
---

# 5.1 — Encoding and encryption: Base64, XOR, symmetric and asymmetric ciphers, Diffie-Hellman and forward secrecy { #encoding-and-encryption }

!!! abstract "What this lesson covers"
    - The difference between **encoding** and **encryption**: both transform data, but only encryption needs a **key** to reverse it
    - How Base64 works (3 bytes → 4 characters), padding, the **URL-safe variant (base64url)** and **Base64 with a shuffled alphabet**
    - The two things that make a cipher strong (the algorithm and the key), and entropy
    - Symmetric ciphers: **stream ciphers** (keystreams and XOR) and **block ciphers** (AES, modes of operation, IVs), and the ECB trap
    - Asymmetric ciphers: public and private keys, signatures, and why they're paired with symmetric ciphers
    - **Diffie-Hellman** and **forward secrecy**: why getting hold of a server's private key doesn't open traffic you recorded earlier
    - **[Correction]** base64url swaps both `+` and `/` for `-` and `_` / **[Changed]** TLS 1.3 and post-quantum hybrid key exchange
    - Lab: decode four kinds of odd value left in a proxy log, one after another (Base64 → shuffled alphabet → XOR → real encryption), compare entropy, see ECB versus CBC, and run DH and forward secrecy experiments (hands-on)

!!! note "Lab environment and conventions"
    Everything was run in this working environment (Ubuntu 24.04) with Python 3.13, cryptography 50.0.1, OpenSSL 3.0.13 and GNU coreutils 9.4 (`base64`, `od`, `tr`). **(Lab output)** was produced on the morning of 14 December 2026 (KST). The case is **(hypothetical)**, and every host name, account and domain is made up. Anyone can rebuild the lab data exactly with the scripts on this page. Part 5 builds on this lesson to cover TLS (Lessons 5.2–5.5) and undocumented protocols (Lessons 5.8–5.9).

## 1. The situation: odd values every five minutes { #situation }

**(Hypothetical)** On the morning of 8 December, the proxy log shows a finance team PC, `10.10.6.41`, making a request to an unfamiliar domain, `cdn-sync.example`, **every five minutes**. The requests look like `/api/v1/ping?d=...`, with a meaningless-looking string after `d=`. The odd thing is that **the version number moves from v1 to v2, v3 and v4, and the shape of the string changes a little each time**.

The endpoint team found a suspicious file on that PC. They haven't had time to analyse it yet, so they've handed over its `strings` output to get us started. Using **only the proxy log and the strings output**, we'll work out what these values are and how far we can decode them.

To do that, we first need to tell whether a string has been **encoded** or **encrypted**. So this lesson walks through the concepts step by step, and then the lab in section 8 decodes the four kinds of value one at a time.

## 2. Encoding and encryption aren't the same thing { #encoding-vs-encryption }

People often use the two words interchangeably, but the results are very different.

- **Encoding** turns data into a **form that suits transmission or storage**. The method is public and there's **no secret**. Anyone who knows the method can reverse (decode) it. Examples: character encodings (ASCII, UTF-8, UTF-16), Base64 for turning binary into text, and compression (gzip, MP3, H.264).
- **Encryption** **hides content from anyone who isn't authorised to see it**. Even when the method (the algorithm) is public, you can't reverse it without the **key**.

**Analogy: translation and a padlock.** Encoding is like **translating** a letter from Korean into English. Anyone who reads English can read it. Encryption is like putting the letter in a **padlocked box**. You can know exactly how the box is built (the algorithm), but without the key you can't open it.

**Where the analogy breaks down.** Encryption also "turns data into a different form", so in the broad sense it's a kind of encoding. You can sum it up as "all encryption is encoding, but not all encoding is encryption". What makes the difference is **whether a key is needed**.

Written as symbols, encryption has these parts.

| Symbol | Meaning |
| --- | --- |
| M | The original message you want to hide (plaintext) |
| K | The key. The same algorithm gives a different result with a different key |
| E | The encryption algorithm: plaintext → ciphertext |
| D | The decryption algorithm: ciphertext → plaintext |

And **D(E(M)) = M** has to hold: decrypting the encrypted message gives you back the original. The same is true of encoding, but there's no K.

**Why does this matter in forensics?** If an attacker's value is only encoded, we can decode it **on our own**. If it's encrypted, we either need to find the key (malware analysis, memory, config files) or judge it by metadata such as **size, timing and frequency** instead of content. Making that call quickly saves a lot of analysis time.

## 3. Base64 { #base64 }

### 3.1 How it works: 3 bytes into 4 characters { #base64-how }

Base64 is the most common encoding on the internet. It's used **wherever binary has to travel through a channel that only carries text**: email attachments (MIME, Lesson 4.2), binary inside XML and JSON, HTTP Basic authentication headers, web request parameters and so on.

The method is simple. Cut the input into **3-byte (24-bit)** groups, split each group into **four 6-bit pieces**, and pick one character per piece from a 64-character alphabet. Six bits can hold values from 0 to 63, which is exactly 64.

| Index | Character |
| --- | --- |
| 0–25 | `A`–`Z` |
| 26–51 | `a`–`z` |
| 52–61 | `0`–`9` |
| 62, 63 | `+`, `/` |

As an example, let's convert the four bytes `1e 08 b6 84` by hand.

| Step | Value |
| --- | --- |
| Bytes | `1e` `08` `b6` `84` |
| Bits | `00011110` `00001000` `10110110` `10000100` |
| 6-bit groups | `000111` `100000` `100010` `110110` `100001` `00`+`0000` |
| Index | 7, 32, 34, 54, 33, 0 |
| Character | `H` `g` `i` `2` `h` `A` |
| Padding | the last group only had 1 byte, so two `=` |
| Result | `Hgi2hA==` |

The last byte, `84`, leaves two bits over, so four zero bits are added to make six (`00`+`0000` → 0 → `A`). Then `=` marks **how many bytes the last 3-byte group was short**: one `=` for one missing byte, `==` for two.

So Base64 output is **about 4/3 (133%)** the size of the input. That's why email attachments come out roughly a third bigger than the original file.

**(Lab output)**

```text
$ printf 'network evidence!' | base64
bmV0d29yayBldmlkZW5jZSE=
$ printf 'network evidence' | base64
bmV0d29yayBldmlkZW5jZQ==
$ printf 'network evidenc' | base64
bmV0d29yayBldmlkZW5j
$ echo 'bmV0d29yayBldmlkZW5j' | base64 -d; echo
network evidenc
$ printf '\x1e\x08\xb6\x84' | base64
Hgi2hA==
```

As you drop one character at a time, the padding goes from `=` to `==` to nothing. And `base64 -d` decoded the unpadded value without complaint. If you know the number of characters you can work out how many bytes were missing, so **padding isn't strictly required**. Plenty of implementations leave it out altogether.

### 3.2 Spotting Base64 { #base64-spotting }

These are the signs that a value in a log might be Base64.

- It only uses `A-Z a-z 0-9 + /` (or `- _`).
- Its length is a multiple of 4, with zero to two `=` on the end (unless padding was dropped).
- Some starts are very common. Plaintext `{"` begins `eyJ`, the `MZ` at the start of a Windows executable begins `TVq`, and the gzip header `1f 8b` begins `H4sI`. They're worth memorising.

### 3.3 [Correction] The URL variant: base64url { #base64url }

The `+` and `/` in standard Base64 mean something special in URLs and file names (`/` separates path segments, and `+` can turn into a space in a query string). So section 5 of RFC 4648 defines **base64url**, which uses **`-` in place of `+` and `_` in place of `/`**. It's sometimes described simply as "`-` used in place of `/`", but in fact **both characters change**, and the `=` padding is usually dropped too (JWT tokens are the classic example).

Two things catch people out in practice.

- **`base64 -d` can't decode base64url.** It stops with "invalid input" as soon as it hits `-` or `_`. Swap them back with `tr '_-' '/+'`, add the padding, then decode (section 8.4). CyberChef's **From Base64** lets you choose the alphabet, which makes life easier (Lesson 1.14).
- **Proxies may log `+` as a space**, or the other way round, keep it percent-encoded as `%2B`. If a decode looks wrong, check the URL decoding first.

### 3.4 Base64 with a shuffled alphabet { #custom-alphabet }

Some attackers keep the Base64 algorithm but **shuffle the order of the 64-character alphabet**. The output still looks like Base64, but decoding it with the standard alphabet gives meaningless bytes. Without the mapping it's hard to decode, so the mapping acts as a kind of "key".

It isn't real encryption, though. The mapping is usually **sitting inside the malware** as a 64-character string, and once you find it, one `tr` command decodes everything. And because a given character always maps to the same character, knowing part of the plaintext lets you rebuild the mapping in reverse. We'll do it in section 8.3.

## 4. What makes a cipher strong { #strength }

A cipher's strength comes down to two things: **the strength of the algorithm** and **the strength of the key**. If either is weak, the whole thing is weak.

**The algorithm.** A private algorithm known only to the sender and receiver is called a **restricted algorithm**. Its security depends on "how many people know the algorithm", so if anyone leaves the group or the program gets reverse engineered, everyone has to change algorithms. Most home-grown encoding in malware falls into this group, which is why it **falls to reverse engineering so easily** (Lesson 5.8).

A good cipher, on the other hand, **stays secure even when the algorithm is public**. This is known as **Kerckhoffs's principle**, after Auguste Kerckhoffs, who set it out in the late 19th century. Widely used algorithms such as AES, ChaCha20 and RSA are all public, and because so many people have tried hard to break them, they're actually more trustworthy for it. The only secret is **the key**.

**The key.** Key strength comes from **length and randomness**. A 128-bit key has 2^128 possible values, so trying them all isn't realistic. But when a key is derived from a password a person chose, the real randomness is far lower (that's what the WPA2 PSK dictionary attack in Lesson 4.7 relies on; Lesson 4.6 section 8.7 ran the same check for a single candidate). When two different keys produce the same output, that's a **collision**.

**Entropy.** Well-encrypted output should be **indistinguishable from random data**. Any repetition or bias in it is a weakness. Measuring the **entropy** of the byte distribution (bits per byte, maximum 8.0) gives you a feel for whether you're looking at proper encryption or flimsy encoding. Just remember that **compressed data has high entropy too** (section 8.6).

## 5. Symmetric ciphers { #symmetric }

A **symmetric cipher** uses **the same key** to encrypt and decrypt. It's computationally light, which suits encrypting large amounts of data. Its weaknesses are just as clear, though.

- Both sides have to **share the same key safely beforehand**. Getting the key across is always the problem.
- Once the key leaks, **every past and future message** encrypted with it is exposed.
- If one member of the group leaves, everyone has to change the key, and even then that person can still read anything encrypted under the old one.

Symmetric ciphers split into **stream ciphers** and **block ciphers**.

### 5.1 Stream ciphers and XOR { #stream }

A stream cipher encrypts **one byte (or bit) at a time**. It uses the key (the seed) to generate a long byte sequence called the **keystream**, then **XORs** the plaintext with the keystream byte by byte.

**XOR** is the operation that gives "1 if the two bits differ, 0 if they're the same". XORing with the same value twice gets you back where you started (`P ⊕ K ⊕ K = P`), so encryption and decryption are the same operation. Because of that, **knowing part of the plaintext hands you the keystream straight away**, since `C ⊕ P = K`. We use exactly this to recover a key in section 8.4.

There are two ways to generate a keystream.

- **Synchronous**: the keystream comes from the key alone, independent of the message. The Second World War Enigma machine is an example. Both machines needed the same rotor and wiring settings (the key), and the rotors turned with each key press, changing the keystream.
- **Self-synchronising**: the keystream is built from **the bytes already processed**. For example, the first byte is XORed with an initial key, and the result becomes the key for the next byte. Change one byte in the middle and everything after it breaks, so tampering shows.

On the plus side, stream ciphers suit messages of any length and can be made fast in hardware. On the down side, a transmission error or loss of sync breaks decryption from that point on.

**[Caution] Reusing a keystream is game over.** XOR two ciphertexts made with the same keystream and the key cancels out, leaving **the XOR of the two plaintexts** (`C1 ⊕ C2 = P1 ⊕ P2`). From there it's a plaintext guessing game. That's what brought down WEP on wireless networks, and malware that **XORs everything with a short fixed key** has the same weakness. RC4 was **prohibited** in TLS by RFC 7465 in 2015 after biases in the start of its keystream, among other problems, came to light. The stream cipher in use today is **ChaCha20** (TLS 1.3, WireGuard).

### 5.2 Block ciphers and modes of operation { #block }

A block cipher encrypts **a fixed-size block** at a time. **AES**, today's standard, uses a 128-bit (16-byte) block and a 128-, 192- or 256-bit key. If the input isn't a multiple of the block size, the end is filled with **padding**. **[Supplement]** Padding is often described as 0x00 bytes, but the most widely used scheme is **PKCS#7**, where each pad byte holds the number of bytes added (three bytes short gives `03 03 03`). Modes that behave like a stream, such as GCM, don't need padding at all.

Use a block cipher on its own (each block encrypted independently with the same key) and **the same plaintext block always produces the same ciphertext block**. That's **ECB** mode, and patterns in the plaintext show straight through into the ciphertext. We'll see it for ourselves in section 8.7.

So in practice a **mode of operation** chains the blocks together. It relies on two ingredients.

- An **initialisation vector (IV)** or **nonce**: a random (or never-repeated) value that changes on every connection. The same plaintext under the same key gives a different result. It doesn't need to be secret and is usually sent in front of the ciphertext.
- **Feedback**: the result of the previous block is mixed into the next one. This gives a block cipher stream-like behaviour. CBC is the classic example.

Modern TLS only uses **AEAD** modes: **AES-GCM** (or ChaCha20-Poly1305). They add an **integrity tag** as they encrypt, so if anyone changes even one byte along the way, decryption fails. From a forensic point of view, AES-GCM output is usually **a 12-byte nonce + ciphertext the same length as the plaintext + a 16-byte tag**, so the length tells you roughly how long the plaintext was (section 8.5).

## 6. Asymmetric (public key) ciphers { #asymmetric }

Asymmetric ciphers use **a matched pair of keys**. One is published (the **public key**) and the other is kept to yourself (the **private key**). Whatever one key encrypts, only the other can decrypt.

- **Encryption**: when Alice encrypts a message with Bob's **public key**, only Bob's **private key** can decrypt it. Not having to share a secret key in advance is the biggest advantage.
- **Signatures**: used the other way round, it proves **who sent something**. Sign a hash of the message with your private key, and anyone with your public key can confirm "this came from the holder of that private key". TLS certificates work this way (Lesson 5.2).

There are weaknesses too.

- **It's computationally heavy.** For the same strength you need much longer keys than with symmetric ciphers (RSA is usually 2048 bits or more), and it's slow.
- You need grounds to believe **"this public key really is Bob's"**. If someone in the middle passes off their own public key as Bob's, it all falls apart (Lesson 5.6). That's why we have systems where certificate authorities (CAs) sign public keys (PKI), or a "web of trust" where many people vouch for each other.

So real protocols (TLS, S/MIME, PGP/GPG) **use both**. The heavy asymmetric cipher is only used at the start to agree on **a short secret (the session key)**, and the bulk of the data is then encrypted with a light symmetric cipher.

## 7. Diffie-Hellman and forward secrecy { #dh-and-pfs }

### 7.1 The problem: leak the private key and the past opens up { #pfs-problem }

Older TLS (up to 1.2) could use **RSA key transport**. The client made the session key material, **encrypted it with the server's public key and sent it across the wire**. It's simple, but it has a fatal flaw. Anyone who **recorded the traffic** and gets the server's private key years later can unwrap the session keys in the recording and read **every past conversation**.

The property that stops this is **forward secrecy (FS)** (once commonly called "perfect forward secrecy", PFS). A fresh **ephemeral key** is made for each connection and thrown away afterwards, so even if the server's long-term private key leaks later, past connections stay safe.

### 7.2 Diffie-Hellman: making a shared secret without sending it { #dh }

The best-known tool for forward secrecy is the **Diffie-Hellman (DH) key exchange**. The key idea is that **both sides end up with the same secret even though the secret itself never crosses the wire**.

1. The two sides agree on two public numbers: a large prime **p** and a generator **g**. Usually these are standard values.
2. Alice picks a secret number **a**, and Bob picks a secret number **b**. Neither is sent to anyone.
3. Alice computes **A = g^a mod p**, and Bob computes **B = g^b mod p**.
4. They swap A and B **in the open**.
5. Alice computes **B^a mod p**, and Bob computes **A^b mod p**. Both equal g^(ab) mod p, so they get **the same value C**. That's the shared secret.

An eavesdropper sees p, g, A and B, but getting a from A means solving the **discrete logarithm problem**, which isn't realistic when p is large enough. In section 8.8 we try it with small numbers and see why small numbers are easy to break.

**Analogy: mixing paint.** The two sides each mix their own secret colour (a, b) into a shared yellow paint (g) and send the result to each other. Each side then mixes its own secret colour into what it received. Only the order differs, so both end up with "yellow + a + b". Separating mixed paint back into its colours is hard, so someone who saw the paint go past can't make the same colour.

**Where the analogy breaks down.** DH doesn't guarantee **who** you're making the key with. If someone in the middle runs DH separately with each side, both sides end up sharing keys with the attacker. That's why in TLS the server **signs its DH public value with its certificate's private key**, proving "this value really came from the server". The long-term private key is only used for **signing**, never for making the session key, which is why leaking it later doesn't expose past traffic.

These days the default is **ECDHE**, which uses **elliptic curves** instead of primes (especially **X25519**). It does the same job with much shorter keys (32 bytes).

**[Supplement] Precomputation attacks.** Many servers reuse the same DH p and g. In 2015 the **Logjam** research showed that with heavy precomputation for a 512-bit p, an individual connection's a or b could be found in about a minute, and warned that a nation-state could plausibly do the same for the then-common 1024-bit p. That's why finite-field DH now uses 2048-bit or larger groups, or elliptic-curve DH.

### 7.3 What it means for forensics { #pfs-forensics }

Forward secrecy is good news for users, but it's a big wall for network forensics.

- **Even with the server's private key, you can't decrypt a recorded pcap.** "Get the web server's key and load it into Wireshark" used to work, but it doesn't work on ECDHE connections.
- The only way in is to **log the session keys** at one end **while the connection is happening**: a browser's `SSLKEYLOGFILE`, the key logging feature on a server or load balancer, or a TLS-intercepting proxy run by the organisation. Lessons 5.4 and 5.7 cover these in detail.
- So much of the time we judge **by metadata rather than content** (who, when, where to, how much, and with what client). That's the subject of Lessons 5.2–5.5.

## 8. Lab: decoding four values from a proxy log { #lab }

### 8.1 Lab data { #lab-data }

The script below creates the proxy log `access51.log` (seven lines) and the strings output `strings51.txt`. All you need is Python 3 and the `cryptography` package (`pip install cryptography`).

??? example "mk51.py — build the lab data"
    ```python
    #!/usr/bin/env python3
    """Lesson 5.1 lab data: a proxy log (access51.log) and strings output from the sample (strings51.txt).
    Deterministic (seed 51): every run produces the same files."""
    import base64, random, sys, os

    out = sys.argv[1] if len(sys.argv) > 1 else "."
    rnd = random.Random(51)

    STD = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    custom = list(STD)
    rnd.shuffle(custom)
    CUSTOM = "".join(custom)
    XKEY = b"\x5a\x13\xc7\x2e"           # 4-byte XOR key

    def b64_custom(data: bytes) -> str:
        s = base64.b64encode(data).decode()
        return s.translate(str.maketrans(STD, CUSTOM))

    def xor(data: bytes, key: bytes) -> bytes:
        return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))

    host = "host=FIN-WS07;user=jkim;os=Windows 11 23H2;av=on"
    msgs = [
        # (time, scheme, plaintext)
        ("09:14:02", "std",    host.encode()),
        ("09:19:02", "std",    b"beat=1;up=3021"),
        ("09:24:03", "custom", b"beat=2;up=3322"),
        ("09:29:03", "custom", b"cmd=ok;dir C:\\Users\\jkim\\Documents\\Finance"),
        ("09:34:04", "xor",    b"beat=3;up=3623"),
        ("09:39:04", "xor",    b"file=budget-2027-draft.xlsx;size=48213;part=1/3"),
        ("09:44:05", "aes",    None),
    ]
    lines = []
    for t, kind, pt in msgs:
        if kind == "std":
            d = base64.b64encode(pt).decode()
        elif kind == "custom":
            d = b64_custom(pt)
        elif kind == "xor":
            d = base64.urlsafe_b64encode(xor(pt, XKEY)).decode().rstrip("=")
        else:
            # real AES-256-GCM ciphertext (key and nonce fixed so the run is reproducible)
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
            key = bytes(rnd.getrandbits(8) for _ in range(32))
            nonce = bytes(rnd.getrandbits(8) for _ in range(12))
            ct = nonce + AESGCM(key).encrypt(nonce, b"file=budget-2027-draft.xlsx;size=48213;part=2/3", None)
            d = base64.urlsafe_b64encode(ct).decode().rstrip("=")
        v = {"std": 1, "custom": 2, "xor": 3, "aes": 4}[kind]
        lines.append(f"2026-12-08T{t}+09:00 10.10.6.41 GET 200 "
                     f"http://cdn-sync.example/api/v{v}/ping?d={d} \"Mozilla/5.0 (Windows NT 10.0; Win64; x64)\"")

    with open(os.path.join(out, "access51.log"), "w") as f:
        f.write("\n".join(lines) + "\n")

    # part of the strings output the endpoint team handed over (a 64-character line is hidden in it)
    noise = ["!This program cannot be run in DOS mode.", ".text", ".rdata", "KERNEL32.dll",
             "WinHttpOpen", "WinHttpSendRequest", "cdn-sync.example", "/api/v%d/ping?d=%s",
             "GetComputerNameW", "GetUserNameW", CUSTOM, "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
             "host=%s;user=%s;os=%s;av=%s", "beat=%d;up=%u"]
    with open(os.path.join(out, "strings51.txt"), "w") as f:
        f.write("\n".join(noise) + "\n")
    ```

??? example "Helper scripts: b64url.sh, xor51.py, ent51.py"
    ```sh
    #!/bin/sh
    # base64url(+패딩 생략)을 표준 base64로 바꿔 디코딩해요
    read d; d=$(echo "$d" | tr '_-' '/+'); while [ $(( ${#d} % 4 )) -ne 0 ]; do d="$d="; done; echo "$d" | base64 -d
    ```

    ```python
    #!/usr/bin/env python3
    """XOR helper.
      xor51.py brute <hex>               try all 256 single-byte keys, show the 3 most readable
      xor51.py known <hex> <known text>  recover key bytes from known plaintext
      xor51.py dec   <hex> <key hex>     decrypt with a repeating key"""
    import sys, string

    def score(b: bytes) -> float:
        ok = sum(1 for c in b if chr(c) in string.ascii_letters + string.digits + " =;:.,-_/\\")
        return ok / len(b)

    cmd, data = sys.argv[1], bytes.fromhex(sys.argv[2])
    if cmd == "brute":
        res = sorted(((score(bytes(c ^ k for c in data)), k) for k in range(256)), reverse=True)[:3]
        for s, k in res:
            print(f"key=0x{k:02x} score={s:.2f} {bytes(c ^ k for c in data)[:24]!r}")
    elif cmd == "known":
        pt = sys.argv[3].encode()
        ks = bytes(a ^ b for a, b in zip(data, pt))
        print("keystream:", ks.hex(" "))
    elif cmd == "dec":
        key = bytes.fromhex(sys.argv[3])
        out = bytes(c ^ key[i % len(key)] for i, c in enumerate(data))
        if all(32 <= c < 127 for c in out):
            print(out.decode())
        else:                      # not readable: show the first bytes only
            print(repr(out[:24]), "...")
    ```

    ```python
    #!/usr/bin/env python3
    """Print byte entropy (bits per byte, max 8.0) and the number of distinct byte values for each file."""
    import sys, math, collections
    for p in sys.argv[1:]:
        b = open(p, "rb").read()
        c = collections.Counter(b)
        h = -sum(n / len(b) * math.log2(n / len(b)) for n in c.values())
        print(f"{p:<22} {len(b):>7} bytes  entropy={h:.2f}  distinct={len(c):>3}")
    ```

First record the hashes, then see how many requests there were and when. Long values are trimmed here.

**(Lab output)**

```text
$ md5sum access51.log strings51.txt
aba6effa78930d01f17cf58f32c88aa8  access51.log
3104ff3e495fd9ef4f50e4b7f6eb9889  strings51.txt
$ wc -l access51.log
7 access51.log
$ awk '{print $1, $5}' access51.log | sed -E 's|http://cdn-sync.example||; s|\?d=.{0,24}.*|?d=...|'
2026-12-08T09:14:02+09:00 /api/v1/ping?d=...
2026-12-08T09:19:02+09:00 /api/v1/ping?d=...
2026-12-08T09:24:03+09:00 /api/v2/ping?d=...
2026-12-08T09:29:03+09:00 /api/v2/ping?d=...
2026-12-08T09:34:04+09:00 /api/v3/ping?d=...
2026-12-08T09:39:04+09:00 /api/v3/ping?d=...
2026-12-08T09:44:05+09:00 /api/v4/ping?d=...
```

The five-minute interval is steady, and only the version in the path changes from v1 to v4. Let's decode them version by version.

### 8.2 v1: plain Base64 { #lab-v1 }

The v1 values only use letters and digits, and the second one ends in `=`. That's textbook Base64.

**(Lab output)**

```text
$ grep -o 'v1/ping?d=[^ ]*' access51.log | cut -d= -f2- | while read d; do echo "$d" | base64 -d; echo; done
host=FIN-WS07;user=jkim;os=Windows 11 23H2;av=on
beat=1;up=3021
```

The first request is a registration message carrying the **host name, user, OS and antivirus status**. After that come heartbeats with a `beat=` counter and what looks like uptime. It's only encoding, so it decoded without any key.

### 8.3 v2: Base64 with a shuffled alphabet { #lab-v2 }

The v2 values also look like Base64, but decoding them with the standard alphabet gives rubbish.

**(Lab output)**

```text
$ grep -o 'v2/ping?d=[^ ]*' access51.log | head -1 | cut -d= -f2-
b5G3aEZdn+GsvpM2MB9=
$ grep -o 'v2/ping?d=[^ ]*' access51.log | head -1 | cut -d= -f2- | base64 -d | od -c | head -2
0000000   o 221 267   h   F   ] 237 341 254 276 223   6   0 037
0000016
```

When something looks like Base64 but won't decode with the standard alphabet, suspect the **shuffled alphabet** from section 3.4. The mapping should be a 64-character string, so look for **a line exactly 64 characters long** in the strings output and check it's made of 64 different characters.

**(Lab output)**

```text
$ awk 'length($0)==64' strings51.txt
I7/EDSxk9ymtMNnvW6cprGU4bJTLFaweC3iBHA5RYXqlVohzsud2ZQ8+O0PKjg1f
$ awk 'length($0)==64' strings51.txt | fold -w1 | sort -u | wc -l
64
```

Exactly one line, and all 64 characters are different. It's very likely a rearranged Base64 alphabet. Use `tr` to map it back to the standard alphabet, then decode.

**(Lab output)**

```text
$ ALPHA=$(awk 'length($0)==64' strings51.txt); STD='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'; grep -o 'v2/ping?d=[^ ]*' access51.log | cut -d= -f2- | while read d; do echo "$d" | tr "$ALPHA" "$STD" | base64 -d; echo; done
beat=2;up=3322
cmd=ok;dir C:\Users\jkim\Documents\Finance
```

After heartbeat number 2 comes a **command result** (`cmd=ok;dir ...`). The attacker has been looking around the user's `Documents\Finance` folder. The mapping was inside the sample, so this was only encoding in the end too.

!!! tip "If you can't find the mapping"
    The mapping might be compressed or obfuscated and not show up in strings. In that case, use values where you know part of the plaintext (heartbeats should start with `beat=`, for instance) and match characters one at a time. Because a given character always maps to the same one, once a few messages pile up you can fill in most of the mapping.

### 8.4 v3: base64url plus XOR { #lab-v3 }

The v3 values contain `_` and `-` and have no padding. That's **base64url**, so `base64 -d` stops if you feed them in directly.

**(Lab output)**

```text
$ grep -o 'v3/ping?d=[^ ]*' access51.log | head -1 | cut -d= -f2-
OHamWmcg_FsqLvQYaCA
$ grep -o 'v3/ping?d=[^ ]*' access51.log | head -1 | cut -d= -f2- | base64 -d | cat -v
base64: invalid input
8vM-&Zg 
```

Converting to standard Base64 with `b64url.sh` gives 14 bytes, but they aren't readable. There's another layer on top of the encoding. XOR is the most common, so start by trying **all 256 single-byte keys**.

**(Lab output)**

```text
$ grep -o 'v3/ping?d=[^ ]*' access51.log | head -1 | cut -d= -f2- | sh scripts/b64url.sh | od -An -tx1
 38 76 a6 5a 67 20 fc 5b 2a 2e f4 18 68 20
$ H=$(grep -o 'v3/ping?d=[^ ]*' access51.log | head -1 | cut -d= -f2- | sh scripts/b64url.sh | od -An -tx1 | tr -d ' \n'); python3 scripts/xor51.py brute $H
key=0x5a score=0.64 b'b,\xfc\x00=z\xa6\x01pt\xaeB2z'
key=0x1d score=0.64 b'%k\xbbGz=\xe1F73\xe9\x05u='
key=0x18 score=0.64 b' n\xbeB\x7f8\xe4C26\xec\x00p8'
```

No key gives clean text, so it isn't a single-byte key. But look at the top result (`0x5a`): only **characters 0, 4, 8 and 12** (`b`, `=`, `p`, `2`) look plausible. That's a strong hint that the key **repeats every four bytes**.

Now use **known plaintext**. The strings output had a format string, `beat=%d;up=%u`, so heartbeats should start with `beat=`. XOR the first five bytes of the ciphertext with `beat=` and out comes the keystream (`C ⊕ P = K`).

**(Lab output)**

```text
$ H=$(grep -o 'v3/ping?d=[^ ]*' access51.log | head -1 | cut -d= -f2- | sh scripts/b64url.sh | od -An -tx1 | tr -d ' \n'); python3 scripts/xor51.py known $H 'beat='
keystream: 5a 13 c7 2e 5a
$ grep -o 'v3/ping?d=[^ ]*' access51.log | cut -d= -f2- | while read d; do H=$(echo "$d" | sh scripts/b64url.sh | od -An -tx1 | tr -d ' \n'); python3 scripts/xor51.py dec $H 5a13c72e; done
beat=3;up=3623
file=budget-2027-draft.xlsx;size=48213;part=1/3
```

The keystream is `5a 13 c7 2e 5a`: a 4-byte key, **`5a13c72e`, repeating**. That key decodes both v3 values. The second one says it's sending `budget-2027-draft.xlsx` as **the first of three pieces**. The case has just moved from "reconnaissance" to **"exfiltration"**.

XOR with a short repeating key falls to exactly this: **estimate the key length → use known plaintext**. Every message uses the same key, so cracking one cracks them all (the [Caution] in section 5.1).

### 8.5 v4: real encryption { #lab-v4 }

The last value, v4, is base64url too. Decoded, it's 75 bytes (150 hex characters). Try the same approach.

**(Lab output)**

```text
$ H=$(grep -o 'v4/ping?d=[^ ]*' access51.log | cut -d= -f2- | sh scripts/b64url.sh | od -An -tx1 | tr -d ' \n'); echo ${#H}; python3 scripts/xor51.py brute $H
150
key=0x9d score=0.36 b'\x1bRM\xd3q\x15I\xe8K2\x9a\xceL\x83F_\x8a\xb3\xc3\xbb\xa1\x8cO\xc5'
key=0x5f score=0.36 b'\xd9\x90\x8f\x11\xb3\xd7\x8b*\x89\xf0X\x0c\x8eA\x84\x9dHq\x01ycN\x8d\x07'
key=0xe1 score=0.35 b'g.1\xaf\ri5\x947N\xe6\xb20\xff:#\xf6\xcf\xbf\xc7\xdd\xf03\xb9'
$ H=$(grep -o 'v4/ping?d=[^ ]*' access51.log | cut -d= -f2- | sh scripts/b64url.sh | od -An -tx1 | tr -d ' \n'); python3 scripts/xor51.py dec $H 5a13c72e
b'\xdc\xdc\x17`\xb6\x9b\x13[\x8c\xbc\xc0}\x8b\r\x1c\xecM=\x99\x08f\x02\x15v' ...
```

Neither a single-byte key nor v3's 4-byte key works. This value was **genuinely encrypted with AES-256-GCM** (see the lab script), so it can't be read without the key. There's still something to learn, though.

- **Length.** Taking 75 bytes as a 12-byte nonce + 47 bytes of ciphertext + a 16-byte tag, the plaintext was 47 bytes. v3's `file=budget-2027-draft.xlsx;size=48213;part=1/3` is exactly 47 bytes, so v4 is very likely **the notice for the next piece of the same file**. This is an inference, of course, and that's how it goes in the report.
- **When it changed.** The method changed between 09:39 and 09:44. The attacker may have updated the module in between, so it's worth looking for other traffic (downloads) around that time.
- **What to do next.** The key isn't on the network. The right move is to ask the endpoint team for a **memory dump** or sample analysis to find it. On the network side, estimate how much was exfiltrated from the **number, size and timing** of the requests after v4.

### 8.6 Using entropy as a guide { #lab-entropy }

With short values, entropy doesn't tell you much (with 47 bytes the maximum is log2(47) ≈ 5.6 bits). So I took a 64 KiB CSV and transformed it several ways for comparison.

??? example "mkbig51.py — build the comparison files"
    ```python
    #!/usr/bin/env python3
    """Build six 64 KiB files for the entropy comparison (seed 51)."""
    import random, base64, zlib, os
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    r = random.Random(51)
    rows = ["date,dept,item,amount"]
    while sum(len(x) + 1 for x in rows) < 65536:
        rows.append(f"2026-{r.randint(1,12):02d}-{r.randint(1,28):02d},"
                    f"{r.choice(['FIN','HR','OPS','IT'])},{r.choice(['travel','licence','hardware','training'])},"
                    f"{r.randint(10,9999)}.{r.randint(0,99):02d}")
    plain = ("\n".join(rows) + "\n").encode()[:65536]
    os.makedirs("big", exist_ok=True)
    open("big/plain.csv", "wb").write(plain)
    open("big/base64.txt", "wb").write(base64.b64encode(plain)[:65536])
    open("big/xor4.bin", "wb").write(bytes(c ^ b"\x5a\x13\xc7\x2e"[i % 4] for i, c in enumerate(plain)))
    open("big/gzip.bin", "wb").write(zlib.compress(plain, 9))
    key = bytes(r.getrandbits(8) for _ in range(32)); nonce = bytes(r.getrandbits(8) for _ in range(12))
    open("big/aesgcm.bin", "wb").write(AESGCM(key).encrypt(nonce, plain, None))
    open("big/random.bin", "wb").write(bytes(r.getrandbits(8) for _ in range(65536)))
    ```

**(Lab output)**

```text
$ python3 scripts/ent51.py big/plain.csv big/base64.txt big/xor4.bin big/gzip.bin big/aesgcm.bin big/random.bin
big/plain.csv            65536 bytes  entropy=4.69  distinct= 40
big/base64.txt           65536 bytes  entropy=5.41  distinct= 55
big/xor4.bin             65536 bytes  entropy=6.49  distinct=129
big/gzip.bin             16201 bytes  entropy=7.98  distinct=256
big/aesgcm.bin           65552 bytes  entropy=8.00  distinct=256
big/random.bin           65536 bytes  entropy=8.00  distinct=256
```

| File | Entropy | How to read it |
| --- | --- | --- |
| Plaintext CSV | 4.69 | Only 40 distinct characters, so it's low |
| Base64 | 5.41 | Only 64 characters in use, so it can't exceed the theoretical 6.0 |
| 4-byte XOR | 6.49 | Higher, but well short of 8. The bias in the plaintext is still there |
| gzip | 7.98 | **Compression is close to 8 as well** |
| AES-GCM | 8.00 | Indistinguishable from random |
| Random | 8.00 | Baseline |

As a rule of thumb:

- **6 or below** with no more than 64 distinct characters is most likely **text encoding** such as Base64.
- **About 6 to 7.5** suggests **flimsy obfuscation** such as a short-key XOR. It's worth trying to decode.
- **Close to 8** means encryption or **compression**. Entropy can't tell those two apart. For compression, check the opening magic bytes (gzip `1f 8b`, zip `PK`, zlib `78 9c`/`78 da`).

### 8.7 Seeing the ECB trap { #lab-ecb }

I encrypted 48 `A` characters (three blocks) under the same key in ECB and CBC modes and printed them 16 bytes at a time.

**(Lab output)**

```text
$ head -c 48 /dev/zero | tr '\0' 'A' | openssl enc -aes-128-ecb -K 000102030405060708090a0b0c0d0e0f -nopad | od -An -tx1 -w16
 dd 4b 1a 0b 47 da a7 06 7d 0b 59 d9 5d 58 a6 ae
*
$ head -c 48 /dev/zero | tr '\0' 'A' | openssl enc -aes-128-cbc -K 000102030405060708090a0b0c0d0e0f -iv 0f0e0d0c0b0a09080706050403020100 -nopad | od -An -tx1 -w16
 15 86 b9 7f 7a e7 54 2a 36 68 a6 ac b0 4d b8 79
 6b 30 c8 a2 5d 47 12 98 b5 10 6b 03 9a 61 f2 f2
 d2 d9 fa 27 57 6c b9 27 3b 6d 1e dc b7 44 87 df
```

ECB shows just one line followed by `*`. `od` **collapses lines identical to the previous one into `*`**, which means all three blocks were exactly the same. The repetition in the plaintext shows straight through. In CBC the IV and the previous block are mixed in, so all three blocks differ. If you see ciphertext in a packet or file with **the same 16-byte chunk repeating**, suspect ECB.

### 8.8 DH and forward secrecy experiments { #lab-dh }

??? example "dh51.py, pfs51.py"
    ```python
    #!/usr/bin/env python3
    """Diffie-Hellman twice: once with tiny numbers, once with X25519 as used by TLS 1.3."""
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from cryptography.hazmat.primitives import serialization as s

    print("== tiny numbers (p=23, g=5) ==")
    p, g = 23, 5
    a, b = 6, 15                       # secrets only Alice and Bob know
    A, B = pow(g, a, p), pow(g, b, p)  # values sent in the clear
    print(f"public: p={p} g={g} A={A} B={B}")
    print(f"Alice computes B^a mod p = {pow(B, a, p)}, Bob computes A^b mod p = {pow(A, b, p)}")
    # An eavesdropper only sees A and B. With p this small, just try every a.
    print("eavesdropper brute force for a:", [x for x in range(1, p) if pow(g, x, p) == A])

    print("== X25519 ==")
    raw = lambda k: k.public_key().public_bytes(s.Encoding.Raw, s.PublicFormat.Raw)
    alice = X25519PrivateKey.from_private_bytes(bytes(range(32)))
    bob = X25519PrivateKey.from_private_bytes(bytes(range(32, 64)))
    print("Alice public:", raw(alice).hex()[:32] + "...")
    print("Bob public  :", raw(bob).hex()[:32] + "...")
    k1, k2 = alice.exchange(bob.public_key()), bob.exchange(alice.public_key())
    print("same shared secret?", k1 == k2, "/", k1.hex()[:32] + "...")
    ```

    ```python
    #!/usr/bin/env python3
    """Forward secrecy experiment.
    (1) RSA key transport: the client encrypts the session key with the server's public key and SENDS it.
        Anyone who recorded the traffic and later gets the server's private key can recover it.
    (2) Ephemeral ECDH: the session key never crosses the wire, so the server's private key is no help."""
    import os
    from cryptography.hazmat.primitives.asymmetric import rsa, padding
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from cryptography.hazmat.primitives import hashes

    server_rsa = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    oaep = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)

    print("== (1) RSA key transport ==")
    session_key = os.urandom(32)
    wire = server_rsa.public_key().encrypt(session_key, oaep)   # what went over the wire (recorded)
    print("encrypted session key on the wire:", len(wire), "bytes")
    stolen = server_rsa                                           # a year later the private key leaks
    print("recorded value + leaked key == session key?", stolen.decrypt(wire, oaep) == session_key)

    print("== (2) ephemeral ECDH ==")
    c_eph, s_eph = X25519PrivateKey.generate(), X25519PrivateKey.generate()
    k_client = c_eph.exchange(s_eph.public_key())
    k_server = s_eph.exchange(c_eph.public_key())
    print("both sides got the same key?", k_client == k_server)
    del c_eph, s_eph                                              # ephemeral keys are thrown away
    print("on the wire: two 32-byte public values only; the session key itself never travelled")
    print("the server's RSA key played no part in this exchange, so leaking it later can't open the recording")
    ```

**(Lab output)**

```text
$ python3 scripts/dh51.py
== tiny numbers (p=23, g=5) ==
public: p=23 g=5 A=8 B=19
Alice computes B^a mod p = 2, Bob computes A^b mod p = 2
eavesdropper brute force for a: [6]
== X25519 ==
Alice public: 8f40c5adb68f25624ae5b214ea767a6e...
Bob public  : 358072d6365880d1aeea329adf912138...
same shared secret? True / 9663aa1da97e848a914a436d04163dfb...
```

With small numbers (p=23) both sides got the same secret, 2, but the eavesdropper found a=6 just as quickly. When p is small you can simply try every value. With X25519, as used in practice, only public values are exchanged and both sides end up with the same 32-byte secret.

**(Lab output)**

```text
$ python3 scripts/pfs51.py
== (1) RSA key transport ==
encrypted session key on the wire: 256 bytes
recorded value + leaked key == session key? True
== (2) ephemeral ECDH ==
both sides got the same key? True
on the wire: two 32-byte public values only; the session key itself never travelled
the server's RSA key played no part in this exchange, so leaking it later can't open the recording
```

With RSA key transport, **the 256 bytes on the wire** carried the session key, so a private key that leaked later unwrapped it. With ephemeral ECDH, the session key never went over the wire at all, and the server's long-term key played no part. That's why, as section 7.3 said, "having the server key doesn't open the pcap".

## 9. Interpreting it in a real investigation { #in-practice }

- **Decide "encoded or encrypted?" in the first 30 seconds.** The character set, length, `=` padding, entropy and repeating patterns usually give it away. If it's encoded, decode it straight away. If it's encrypted, switch to metadata analysis and getting the key (endpoint, memory).
- **Obfuscation isn't encryption.** As with v1 to v3 here, a lot of malware uses **flimsy schemes** such as Base64, shuffled alphabets and short-key XOR. If you know part of the plaintext (format strings, fixed headers), nearly all of it can be decoded. Always look at the strings output and any sample analysis report alongside the traffic.
- **Note when the scheme changed.** A change like v3 → v4 may mean the attack tool was updated. The time around it is an important lead.
- **Keep decoded content alongside the original.** In the report, record the original value, the method used (mapping, key), the result, and commands that reproduce it. Evidence carries more weight when someone else can reproduce the same result.
- **Even encrypted values don't lie about length.** Take away an AEAD's fixed overhead (nonce + tag) and you know the plaintext length quite precisely. Estimating HTTP request and response sizes from TLS record lengths works on the same principle (Lesson 5.3).

## 10. Updates as of 2026 { #updates-2026 }

- **[Changed] Forward secrecy is mandatory in TLS 1.3.** TLS 1.3 (RFC 8446, 2018) removed RSA key transport and static DH, leaving only ephemeral (EC)DHE. So "decrypt with the server's private key" only works on TLS 1.2-and-earlier connections that used RSA key exchange (Lesson 5.4).
- **[Changed] Post-quantum hybrid key exchange is now the default.** Major browsers have turned on **X25519MLKEM768**, which combines X25519 with ML-KEM-768, by default (Chrome and Edge 131+, Firefox desktop 132+, Apple operating systems 26+ and others, per Microsoft's December 2026 summary). The aim is to defeat **"harvest now, decrypt later"**, where traffic recorded today is decrypted by a quantum computer later. In packets, the key_share in the Client Hello grows to around 1,200 bytes, so a Client Hello can show up **split across two TCP segments** (Lesson 5.2).
- **[Supplement] Revision of the Base64 standard**: an Internet-Draft revising RFC 4648 (draft-josefsson-rfc4648bis) is in progress. The base64url definition (`-`, `_`) is unchanged.
- **[Supplement] CyberChef** can do almost everything in this lesson as a recipe (choosing a Base64 alphabet, XOR, XOR brute force, entropy, AES decryption). If you're less comfortable on the command line, see the CyberChef part of Lesson 1.14.

## 11. Summary { #summary }

- Encoding can be reversed **without a key**; encryption can only be reversed **with the key**.
- Base64 turns 3 bytes into 4 characters (about 133%). `=` marks missing bytes and can be left out. base64url uses `-` and `_`.
- A shuffled Base64 alphabet and short-key XOR are **obfuscation**. They fall to finding the mapping, estimating the key length, and known plaintext.
- A good cipher is secure even with a public algorithm; the only secret is **the key**. Its output is indistinguishable from random (entropy ≈ 8). But **compression is close to 8 too.**
- Symmetric ciphers are fast but getting the key across is hard; asymmetric ciphers make key delivery easy but are slow. So they're used together.
- **DH/ECDHE** builds a shared secret without sending it. That gives you **forward secrecy**, and the server's private key can't open past traffic.

## Review questions { #review }

**Question 1. (Telling them apart)** A log value only uses `A-Z a-z 0-9 + /` and ends in `==`. Is it encrypted?

??? success "Answer and explanation"
    **You can't tell yet. All you know for sure is that it's Base64 encoded.** Decode it with standard Base64 first. If the result is readable, it was just encoding. If the result is byte soup, there's another layer inside (a shuffled alphabet, XOR, real encryption, or compression). Check the entropy and magic bytes of the result to decide the next step. Looking like Base64 only means "it was made safe to carry as text"; it says nothing about secrecy.

**Question 2. (base64url)** `base64 -d` fails with "invalid input". The value contains `_` and `-`, and its length isn't a multiple of 4. What do you do?

??? success "Answer and explanation"
    It's **base64url** (RFC 4648 section 5). Swap back to the standard alphabet with `tr '_-' '/+'`, add `=` until the length is a multiple of 4, then decode. Choosing the URL-safe alphabet in CyberChef's From Base64 also works. It's not encryption, just an encoding made safe for URLs.

**Question 3. (XOR)** You tried a single-byte XOR brute force on a value XORed with a short key, and only every few characters came out readable. What does that tell you, and what's next?

??? success "Answer and explanation"
    **The spacing of the readable characters is the key length** (right every fourth character means a 4-byte key). Next, find **known plaintext**: a fixed protocol header, a format string from the malware (`beat=` in this lab), or file magic bytes (`MZ`, `PK`, `%PDF`). XOR the ciphertext with the plaintext to get the keystream, and if the key repeats, it decodes every other message too.

**Question 4. (Entropy)** A suspicious file has an entropy of 7.98. Can you report that it's encrypted?

??? success "Answer and explanation"
    **Not yet.** **Compressed data is close to 8 as well.** Check the magic bytes first (gzip `1f 8b`, zip `PK\x03\x04`, zlib `78 9c`/`78 da`, 7z `37 7a bc af`) and try decompressing. If there's still no structure, write it up as "likely encrypted", as an inference. Entropy is an indicator to help you decide, not a conclusion.

**Question 5. (Forward secrecy)** You've been given the victim web server's TLS private key. If you load it into Wireshark, can you read all the HTTPS traffic you recorded last week?

??? success "Answer and explanation"
    **Mostly not.** The private key only opens TLS 1.2-and-earlier connections that used **RSA key transport**. For connections using ECDHE (forward secrecy), and **every TLS 1.3 connection**, the session key never crossed the wire and the server's private key was only used for signing, so the key doesn't help. To see future traffic you have to set up key logging (SSLKEYLOGFILE, server or load balancer key logs) or TLS interception **in advance** (Lessons 5.4 and 5.7).

**Question 6. (ECB)** Looking at an encrypted file 16 bytes at a time, you see the same chunk repeated several times. What might you suspect?

??? success "Answer and explanation"
    That it was encrypted in **ECB mode**. ECB always turns the same plaintext block into the same ciphertext block, so repetition in the plaintext (zero-filled areas, identical record headers and so on) shows straight through. You can't read the content without the key, but you can infer the plaintext's structure (which parts repeat, the record size). If an attacker built the tool, there are probably other holes too (a fixed or hard-coded key).

## References { #references }

- Tools used in this environment: Python 3.13, cryptography 50.0.1, OpenSSL 3.0.13, GNU coreutils 9.4. Output was produced on the morning of 14 December 2026 (KST).
- S. Josefsson, [RFC 4648 — The Base16, Base32, and Base64 Data Encodings](https://www.rfc-editor.org/rfc/rfc4648) (section 4 standard alphabet, section 5 base64url, section 3.2 padding). Checked: 14 December 2026.
- A. Popov, [RFC 7465 — Prohibiting RC4 Cipher Suites](https://www.rfc-editor.org/rfc/rfc7465). Checked: 14 December 2026.
- E. Rescorla, [RFC 8446 — The Transport Layer Security (TLS) Protocol Version 1.3](https://www.rfc-editor.org/rfc/rfc8446) (removal of static RSA and DH, section 1.2). Checked: 14 December 2026.
- D. Adrian et al., [Imperfect Forward Secrecy: How Diffie-Hellman Fails in Practice](https://weakdh.org/) (Logjam, 2015). Checked: 14 December 2026.
- Microsoft Tech Community, [Browsers and Post-Quantum Cryptography](https://techcommunity.microsoft.com/blog/post-quantum-crypto-tech-blog/browsers-and-post-quantum-cryptography/4579454) (default X25519MLKEM768 versions by browser, December 2026). Checked: 14 December 2026.
- In this series: [Lesson 1.14](../part-1/working-environment-tips.md) (CyberChef), [Lesson 4.2](../part-4/smtp-dialogue.md) (MIME and Base64), [Lesson 4.6](../part-4/wireless-frames.md) (WPA2 key derivation).

!!! note "About this page"
    These are personal study notes, rewritten from a range of learning materials. The lab data was built with the scripts on this page, and the results were produced by running them in this environment. The case, names, addresses and domains are hypothetical.
