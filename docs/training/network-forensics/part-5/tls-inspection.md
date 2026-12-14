---
title: "5.7 — TLS inspection in the enterprise: interception proxies, certificate pinning, Certificate Transparency"
tags:
  - training
  - network-forensics
  - tls
  - proxy
  - polarproxy
---

# 5.7 — TLS inspection in the enterprise: interception proxies, certificate pinning, Certificate Transparency { #tls-inspection }

!!! abstract "What this lesson covers"
    - The defender's "middle": what proxies, NSM, IDS and DLP look at, and what encryption takes away from them
    - Weak keys, weak key exchange and **downgrades**: ways around encryption without breaking it, and how TLS defends against them
    - The kinds of **TLS inspection products** (web proxies, next-generation firewalls, decryption taps) and how **on-the-fly certificate generation** works
    - Lab: set up a company TLS inspection proxy with PolarProxy, **tell intercepted connections from the rest**, read the decrypted pcap, and check privacy exemptions and automatic bypasses for pinned apps (run for real)
    - How **certificate pinning**, the now-dead HPKP and **Certificate Transparency** interact with TLS inspection
    - Legal and privacy issues, scoping, and what's left when you can't decrypt

!!! note "Lab environment and conventions"
    I brought the ten lab sites from Lesson 5.5 (Python TLS servers and a made-up public CA, "Example Trust") back up on loopback and put NETRESEC's **PolarProxy 2.0.2** (free edition, released 8 September 2026) in front of them as an HTTP CONNECT proxy. The clients were curl 8.5.0 (OpenSSL 3.0.13), Python 3.13 and `openssl s_client`; analysis was done with tshark 4.2.2. Everything ran on one machine (`127.0.0.1`), so every address is the same and the legs are told apart by port (8080 = PC↔proxy, 44301–44310 = proxy↔site). The **(Lab output)** blocks were produced on the afternoon of 14 December 2026 (KST). The few **(Illustrative output)** blocks were constructed to explain a point and are not the result of running anything. The case is **(hypothetical)**.

## 1. The situation: the company has switched on TLS inspection { #situation }

**(Hypothetical)** The company has decided to send HTTPS from the user segment through an **inspection proxy**. The security team now gets the decrypted traffic as pcap and can analyse it with the tools it already has (Zeek, Arkime and so on). As the investigator, you need to know:

1. How can you tell which connections were **intercepted** and which were **passed straight through**?
2. What does a capture on the outside (internet side) of the proxy show, and what does it hide?
3. What's left behind by connections that aren't decrypted (privacy exemptions, pinned apps)?
4. How far can this kind of inspection legitimately go?

## 2. The defender in the middle { #defensive-mitm }

In Lesson 5.6 we saw that being in the middle is a technique both attackers and investigators use. A company network already has plenty of **devices that look inside traffic**.

| Device | What it does | Once traffic is encrypted |
| --- | --- | --- |
| Forward proxy | Makes requests on the PC's behalf and filters or blocks by URL, DNS, IP, MIME type or keyword. More advanced products also look for patterns such as beaconing | For HTTPS you only see the CONNECT destination and the SNI |
| NSM (network security monitoring) | Records protocol metadata in advance, Zeek-style. It's more about building up a record than hunting for signatures | Only TLS handshake fields, sizes and timing remain |
| IDS | Mainly looks for known-bad patterns (signatures) in **inbound** traffic | Content signatures stop working |
| DLP (data loss prevention) | Mainly looks for sensitive-data patterns (national ID numbers, classification markings and so on) in **outbound** traffic | Can't inspect content |

Encryption is designed precisely to **stop people looking**, so most of these devices are left blind. That leaves two broad options: **make the encryption weaker** (section 3), or **stand where the encryption ends, decrypt and re-encrypt** (section 4 onwards).

## 3. Weak keys, weak key exchange, downgrades { #weak-crypto }

### 3.1 Weak keys { #weak-keys }

A good cipher is designed so that every key is equally strong. If there are only a handful of exceptions, implementations can simply avoid them, but if there are lots, that's a design flaw. DES, for example, has **four known weak keys**, for which encryption and decryption are the same operation (plus 12 semi-weak keys that work in pairs).

Malware authors more often weaken keys themselves:

- They use **dictionary words as keys**, which a dictionary attack will find.
- They use only **part of the key space**. Put a 20-bit key in a 32-bit slot and pad the rest with `0x00`, and the search space shrinks dramatically.
- They **hard-code the key in the program**, or send the key **in the clear over another channel**. If the key exchange is weak, it doesn't matter how strong the key is.

We'll go after weaknesses like these for real in Lessons 5.8–5.9 (protocol analysis).

### 3.2 Downgrades { #downgrade }

A device in the middle that **swaps the client's cipher suite list for a single weak suite** can push both sides into agreeing on weak encryption. That's a downgrade attack. Modern TLS has defences built in:

- **The TLS 1.3 handshake signature**: the server signs the whole handshake (CertificateVerify) and both sides confirm it with Finished, so tampering with the list in the middle is detected.
- **The downgrade sentinel**: when a server that supports TLS 1.3 negotiates 1.2 or lower, it puts a sentinel value starting with `DOWNGRD` in the last eight bytes of the Server Random (RFC 8446 section 4.1.3). A client that knows 1.3 spots this and detects the attack.
- **TLS_FALLBACK_SCSV** (RFC 7507): signals when an older client lowers its version on a "retry", so the server can refuse an unjustified downgrade.

So legitimate TLS inspection devices today don't downgrade; they **split the connection in two** (section 4).

## 4. TLS inspection products { #inspection-products }

### 4.1 How it works { #how-it-works }

A TLS inspection (interception) device sits between the PC and the server and **pretends to be the server to the PC, and the client to the server**.

1. The PC tries to connect to `www.bookshop.example`. The device takes the connection.
2. The device opens a **separate TLS connection** to the real server, receives the server certificate and checks it.
3. The device **makes up a certificate for that name on the spot** (on-the-fly certificate generation), signs it with the **company's own root CA**, and presents it to the PC.
4. Company-managed PCs **already have this company root in their trust store**, so they connect without any warning.
5. The device can decrypt both sides, so it inspects and records the plaintext in the middle, then re-encrypts and passes it on.

The key point is that **the company controls the trust store**. An outside attacker who can't touch the trust store would have to trick or compromise a public CA to do the same thing. That's why the 2011 compromises of the Comodo and DigiNotar CAs, which led to fake but "valid" certificates being issued, were such a shock (DigiNotar was distrusted afterwards and went bankrupt).

### 4.2 Kinds of product { #product-types }

| Category | Examples | Characteristics |
| --- | --- | --- |
| Web proxy | Zscaler (cloud), Broadcom's web security products (formerly Symantec and Blue Coat), Forcepoint, open-source Squid (`ssl_bump`) | Focused on HTTPS. The proxy log records the full URL (Lesson 1.3) |
| Firewall / next-generation IPS | Palo Alto Networks, Cisco (the former Sourcefire line, Firepower → Secure Firewall), etc. | An inline device decrypts according to policy |
| Decryption tap | Commercial products such as Gigamon; **NETRESEC PolarProxy** (has a free edition) | Exports the decrypted plaintext as **pcap or a stream**, which you can feed straight into existing tools such as Arkime and Zeek. Built for investigations and security operations |

Some products also handle other encrypted protocols such as SSH/SCP and SFTP. Commercial products are strong on performance and on bundling lots of features together; open-source ones on transparency and cost.

## 5. Lab: what you can see behind a TLS inspection proxy { #lab }

### 5.1 Lab setup { #lab-setup }

I ran PolarProxy as the company HTTPS proxy (`127.0.0.1:8080`) and made five kinds of connection.

| Step | Client | Site | Expected |
| --- | --- | --- | --- |
| 1 | curl | `www.bookshop.example` | Inspected (decrypted) |
| 2 | curl (TLS 1.2 max) | `www.news-today.example` | Inspected; certificates visible in the clear |
| 3 | curl, search term POSTed | `docs.cloudsuite.example` | Inspected |
| 4 | curl | `sync.vaultbox.example` (password vault) | **Privacy exemption** (`--bypassexact`) |
| 5 | Python "chat app", twice | `api.teamchat.example` | The app **only trusts its own CA bundle**, so the first connection fails → automatic bypass (`--bypassonfail`) → the second succeeds |

The company PC's trust store (`company-trust.pem`) holds both the public root (Example Trust, for the lab) and the proxy root. The chat app uses only the CA bundle it ships with (the simplest form of pinning).

??? example "cap57.sh — starting the sites, proxy and clients, and capturing"
    ```sh
    #!/bin/sh
    # Lesson 5.7 capture: lab sites from 5.5, PolarProxy as the company's inspecting HTTPS proxy, a few clients.
    cd "$(dirname "$0")/.."
    unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY all_proxy ALL_PROXY no_proxy NO_PROXY
    ip link set lo mtu 1500; ethtool -K lo tso off gso off gro off >/dev/null 2>&1
    for n in www.news-today.example www.bookshop.example docs.cloudsuite.example api.teamchat.example sync.vaultbox.example; do
      grep -q " $n$" /etc/hosts || echo "127.0.0.1 $n" >> /etc/hosts; done
    rm -f decrypted57.pcap flows57.log wire57.pcap
    echo sync.vaultbox.example > bypass57.txt                 # privacy exception: the password vault
    pkill -f srv55.py; python3 ../55/scripts/srv55.py pki > srv.log 2>&1 &
    pp/PolarProxy --httpconnect 127.0.0.1:8080 --cacert cn:"Corp TLS Inspection CA" --leafcert sign \
      --bypassexact bypass57.txt --bypassonfail 1:3600 --autoflush 1 -w decrypted57.pcap -f flows57.log -x corp-inspect-ca.cer \
      > pp.log 2>&1 &
    sleep 4
    openssl x509 -inform der -in corp-inspect-ca.cer -out corp-inspect-ca.pem
    cat corp-inspect-ca.pem pki/trust.pem > company-trust.pem   # managed PCs trust the public roots plus the inspection CA
    tcpdump -q -i lo -s 0 -w wire57.pcap 'tcp port 8080 or tcp portrange 44301-44310' 2>/dev/null & T=$!
    sleep 1
    P="-s -x http://127.0.0.1:8080 --cacert company-trust.pem"
    curl $P https://www.bookshop.example:44304/basket -o /dev/null
    curl $P --tls-max 1.2 https://www.news-today.example:44303/today -o /dev/null   # an older client limited to TLS 1.2
    curl $P -d 'q=quarterly+report' https://docs.cloudsuite.example:44305/search -o /dev/null
    curl $P https://sync.vaultbox.example:44307/v2/sync -o /dev/null
    python3 scripts/pinned57.py https://api.teamchat.example:44306/v3/socket 127.0.0.1:8080 pki/trust.pem
    python3 scripts/pinned57.py https://api.teamchat.example:44306/v3/socket 127.0.0.1:8080 pki/trust.pem
    sleep 3; kill $T; sleep 1
    sleep 2; pkill -TERM -f PolarProxy; sleep 3; pkill -9 -f PolarProxy; pkill -f srv55.py
    ```

??? example "pinned57.py — a chat app that trusts only its own CA bundle"
    ```python
    # A chat app that ships its own CA bundle and trusts nothing else (a simple form of pinning).
    # Usage: pinned57.py <url> <proxy_host:port> <own_ca.pem>
    import ssl, sys, socket, urllib.parse
    url = urllib.parse.urlsplit(sys.argv[1]); ph, pp = sys.argv[2].split(":")
    ctx = ssl.create_default_context(cafile=sys.argv[3])          # only the vendor's own root
    s = socket.create_connection((ph, int(pp)), timeout=10)
    s.sendall(f"CONNECT {url.hostname}:{url.port} HTTP/1.1\r\nHost: {url.hostname}:{url.port}\r\n\r\n".encode())
    resp = b""
    while b"\r\n\r\n" not in resp:
        resp += s.recv(4096)
    try:
        t = ctx.wrap_socket(s, server_hostname=url.hostname)
        t.sendall(f"GET {url.path} HTTP/1.1\r\nHost: {url.hostname}\r\nConnection: close\r\n\r\n".encode())
        print("connected:", t.recv(200).split(b"\r\n")[0].decode())
    except ssl.SSLError as e:
        print("refused:", e.reason)
    ```

These are the decisions the proxy made for each connection.

**(Lab output)**

```text
$ grep -E 'Action|unknown_ca' pp.log | cut -c5-
8080] 127.0.0.1 -> www.bookshop.example:44304 Action: INSPECT
8080] 127.0.0.1 -> www.news-today.example:44303 Action: INSPECT
8080] 127.0.0.1 -> docs.cloudsuite.example:44305 Action: INSPECT
8080] 127.0.0.1 -> sync.vaultbox.example:44307 Action: BYPASS
8080] 127.0.0.1 -> api.teamchat.example:44306 decrypt_fail_errorcode 0x0A000418 (unknown_ca)
8080] 127.0.0.1 -> api.teamchat.example:44306 Action: BYPASS
```

Three were **INSPECT** (decrypted), the vault was **BYPASS** because of the exemption list, and the chat app's first connection ended with the client sending an `unknown_ca` alert and hanging up, after which it switched to **BYPASS**. The app printed `refused: CERTIFICATE_VERIFY_FAILED` the first time and `connected: HTTP/1.1 200 OK` the second.

### 5.2 The certificate the PC received: spotting an intercepted connection { #lab-certificate }

I compared the certificate received when connecting to the same site **directly** with the one received **through the proxy**.

**(Lab output)**

```text
$ openssl s_client -connect 127.0.0.1:44304 -servername www.bookshop.example </dev/null 2>/dev/null | openssl x509 -noout -subject -issuer -serial -startdate -enddate -ext subjectAltName -fingerprint -sha256 | grep -v X509v3
subject=CN = www.bookshop.example
issuer=O = Example Trust, CN = Example Trust DV CA 1
serial=03A45F02C8E17B3A
notBefore=Oct 19 22:40:07 2026 GMT
notAfter=Jan 17 22:40:06 2027 GMT
    DNS:www.bookshop.example, DNS:bookshop.example
sha256 Fingerprint=F4:3B:4C:2E:7A:58:DF:94:2D:95:5A:74:44:EA:87:D2:02:4B:C2:A6:D8:AB:D6:9D:F1:57:BE:0D:79:09:5A:DD
$ openssl s_client -proxy 127.0.0.1:8080 -connect www.bookshop.example:44304 -servername www.bookshop.example </dev/null 2>/dev/null | openssl x509 -noout -subject -issuer -serial -startdate -enddate -ext subjectAltName -fingerprint -sha256 | grep -v X509v3
subject=CN = www.bookshop.example
issuer=CN = Corp TLS Inspection CA
serial=ADD83A82DCBC8642A0A7B315F432E373
notBefore=Oct 19 22:40:07 2026 GMT
notAfter=Jan 17 22:40:06 2027 GMT
    DNS:www.bookshop.example, DNS:bookshop.example
sha256 Fingerprint=6E:10:2E:93:90:FC:AB:7B:98:AD:D3:F1:63:65:CC:6E:16:F1:C0:83:62:1E:D3:23:12:C9:77:39:E3:DC:F4:72
```

By default (`--leafcert clone`), PolarProxy **copies** the original certificate. In the lab I used `--leafcert sign` (sign with the proxy root even when the original certificate isn't trusted), because the proxy doesn't know the lab's public root; as the output shows, it still copied the contents. The subject (CN), SAN list and validity period are identical. What differs is the **issuer** (`Corp TLS Inspection CA`), the **serial number** (random; there's also a `cloneserials` option that copies the original number too), the **public key** and therefore the **fingerprint**. A user who clicks the padlock and checks only the name and dates won't notice anything, but the **issuer and fingerprint** give it away straight away.

**(Lab output)**

```text
$ openssl x509 -in corp-inspect-ca.pem -noout -subject -issuer -startdate -enddate -fingerprint -sha256
subject=CN = Corp TLS Inspection CA
issuer=CN = Corp TLS Inspection CA
notBefore=Dec 14 05:22:35 2023 GMT
notAfter=Dec 14 05:22:35 2036 GMT
sha256 Fingerprint=C5:DB:80:37:70:B9:10:41:1A:AB:88:E5:24:A6:89:BD:2B:4F:56:0B:C0:3C:36:70:33:B0:C0:EE:AC:1F:75:EA
$ openssl s_client -proxy 127.0.0.1:8080 -connect www.bookshop.example:44304 -servername www.bookshop.example -CAfile company-trust.pem </dev/null 2>/dev/null | grep -E '^ *[0-9] s:|^ +i:|Verify return code'
 0 s:CN = www.bookshop.example
   i:CN = Corp TLS Inspection CA
Verify return code: 0 (ok)
```

- The proxy root's validity starts **three years before it was created** (14 December 2023). By this lab's clock, the root had only just been made. The date is set to make it look older, so **don't use the root's dates to estimate when inspection was introduced.**
- The chain the proxy sent to the PC is **just the leaf certificate** (only `0 s:` is listed). The PC verifies it directly against the proxy root in its trust store (`Verify return code: 0 (ok)`).

To check on the PC itself, look for the company root in the trust store. The example below just shows the format.

**(Illustrative output)**

```text
PS C:\> Get-ChildItem Cert:\LocalMachine\Root | ? Subject -like '*Inspection*' | ft Subject,NotBefore,Thumbprint
Subject                      NotBefore              Thumbprint
-------                      ---------              ----------
CN=Corp TLS Inspection CA    14/12/2023 2:22:35 PM  9F3C...E1A7
```

### 5.3 On the wire: fingerprints on the two legs { #lab-two-legs }

I pulled out every Client Hello in front of the proxy (8080) and behind it (443xx).

**(Lab output)**

```text
$ tshark -r wire57.pcap -Y 'tls.handshake.type==1' -T fields -e tcp.dstport -e tls.handshake.extensions_server_name -e tls.handshake.ja4 | sort -k1,1n -k2
8080	api.teamchat.example	t13d171100_ab0a1bf427ad_8e6e362c5eac
8080	api.teamchat.example	t13d171100_ab0a1bf427ad_8e6e362c5eac
8080	docs.cloudsuite.example	t13d3112h2_e8f1e7e78f70_b26ce05bbdd6
8080	sync.vaultbox.example	t13d3112h2_e8f1e7e78f70_b26ce05bbdd6
8080	www.bookshop.example	t13d3112h2_e8f1e7e78f70_b26ce05bbdd6
8080	www.news-today.example	t12d2807h2_d943125447b4_a44c6288192a
44303	www.news-today.example	t12d0909h2_6c807cedc4b4_0f0eab847d69
44304	www.bookshop.example	t13d1212h2_a538d02d76d5_f6eeaf393d2e
44305	docs.cloudsuite.example	t13d1212h2_a538d02d76d5_f6eeaf393d2e
44306	api.teamchat.example	t13d121100_a538d02d76d5_f6eeaf393d2e
44306	api.teamchat.example	t13d171100_ab0a1bf427ad_8e6e362c5eac
44307	sync.vaultbox.example	t13d3112h2_e8f1e7e78f70_b26ce05bbdd6
```

- **PC → proxy leg (8080)**: each program's own fingerprint, unchanged. curl shows the same `t13d3112h2_...` as in Lesson 5.3, Python `t13d171100_...`, and curl limited to TLS 1.2 `t12d2807h2_...`.
- **Proxy → site leg (443xx), inspected connections**: whatever the client, you see **the proxy's fingerprint** (`t13d1212h2_a538d02d76d5_...`). To a sensor on the outside, every PC looks like a single program (Lesson 5.5, question 6). Interestingly, for the client limited to TLS 1.2, the proxy also connected out with TLS 1.2 (`t12d0909h2_...`): it appears to follow the highest version the client offered. The chat app's failed first connection also carries a proxy fingerprint, without ALPN (`t13d121100_...`).
- **Bypassed connections (the vault, and the chat app's second attempt)**: the **client's original fingerprint** goes out on the outside leg as well, because the proxy passes the bytes through untouched. In an outside capture, "a connection that isn't the proxy's fingerprint" is a clue that the connection was bypassed.

On a TLS 1.2 connection, where certificates travel in the clear, you can see the difference on the wire too.

**(Lab output)**

```text
$ tshark -r wire57.pcap -Y 'tls.handshake.type==11' -T fields -e tcp.srcport -e x509sat.printableString -e x509sat.uTF8String -E occurrence=a -E aggregator=' | '
44303		Example Trust Example Trust DV CA 1 www.news-today.example Example Trust Example Trust Root R1 Example Trust Example Trust DV CA 1
8080	Corp TLS Inspection CA www.news-today.example	
44307		Example Trust Example Trust DV CA 1 sync.vaultbox.example Example Trust Example Trust Root R1 Example Trust Example Trust DV CA 1
8080		Example Trust Example Trust DV CA 1 sync.vaultbox.example Example Trust Example Trust Root R1 Example Trust Example Trust DV CA 1
```

News site (TLS 1.2): the outside leg (44303) carries the real chain (Example Trust DV CA 1 → leaf), while the inside leg (8080) carries only a leaf signed by `Corp TLS Inspection CA`. The bypassed vault (a TLS 1.2 server) shows the **real chain** on the inside leg as well. With Zeek on the inside of the proxy, you can count inspected connections straight from the issuer in `x509.log` (though not on TLS 1.3 legs, where the certificate is encrypted; see Lesson 5.2).

### 5.4 What the proxy logs { #lab-flows }

PolarProxy's flow log (`-f`) records, for each connection, the **inside 5-tuple, outside 5-tuple, domain, original server certificate hash (SHA-1), the 5-tuple in the decrypted pcap, and the client's JA3 and JA4**. I've trimmed the leading timestamp column and the decrypted 5-tuple column.

**(Lab output)**

```text
$ cut -f2,3,4,5,7,8 flows57.log | tr -d '\r'
127.0.0.1:47424-127.0.0.1:8080	127.0.0.1:43806-127.0.0.1:44304	www.bookshop.example	04270cdc73d823b38012dd74d2c878ef9c4cb28a	0149f47eabf9a20d0893e2a44e5a6323	t13d3112h2_e8f1e7e78f70_b26ce05bbdd6
127.0.0.1:47434-127.0.0.1:8080	127.0.0.1:34304-127.0.0.1:44303	www.news-today.example	0d731dedc81070316281da8ebf6c36a6a7aa2538	87b9bfc7da97115ed2276737b09f8d74	t12d2807h2_d943125447b4_a44c6288192a
127.0.0.1:47446-127.0.0.1:8080	127.0.0.1:52036-127.0.0.1:44305	docs.cloudsuite.example	0dac1e2fa1bbc6225078d7cd41adbf34feee813e	0149f47eabf9a20d0893e2a44e5a6323	t13d3112h2_e8f1e7e78f70_b26ce05bbdd6
127.0.0.1:47456-127.0.0.1:8080	127.0.0.1:36640-127.0.0.1:44307	sync.vaultbox.example		0149f47eabf9a20d0893e2a44e5a6323	t13d3112h2_e8f1e7e78f70_b26ce05bbdd6
127.0.0.1:47466-127.0.0.1:8080	127.0.0.1:55858-127.0.0.1:44306	api.teamchat.example		e8df55bdfa49d878dc07891c00a025ce	t13d171100_ab0a1bf427ad_8e6e362c5eac
```

- The source ports on the inside (`...:8080`) and outside (`...:44304`) differ. **This log is what links the two legs.** When you get an alert on the outside (say, an IP that's on a threat intel list), you need the proxy log to find out which PC it was.
- The original server certificate hash is present **only for inspected connections**. For bypassed connections the proxy never checks the certificate, so the field is empty.
- JA3 and JA4 are the **client (inside)** fingerprints. The proxy records values for you that an outside sensor can't see.

### 5.5 The decrypted pcap { #lab-decrypted }

The `decrypted57.pcap` that PolarProxy writes is an **ordinary TCP session pcap** carrying plaintext HTTP, so normal tools read it straight away.

**(Lab output)**

```text
$ tshark -r decrypted57.pcap -Y http.request -T fields -e ip.src -e tcp.dstport -e http.host -e http.request.method -e http.request.uri -e urlencoded-form.key -e urlencoded-form.value
127.0.0.1	44304	www.bookshop.example:44304	GET	/basket		
127.0.0.1	44303	www.news-today.example:44303	GET	/today		
127.0.0.1	44305	docs.cloudsuite.example:44305	POST	/search	q	quarterly report
```

The requests from the three inspected connections are visible in plaintext, right down to the search term in the POST body (`q=quarterly report`). **The bypassed vault and chat app aren't in this file.** By default, even the encrypted bytes of bypassed connections aren't written (they are with `--writeall`). If you look only at the decrypted pcap and conclude "that PC didn't use HTTPS at that time", you'll be wrong.

### 5.6 The certificate on a bypassed connection { #lab-bypass }

**(Lab output)**

```text
$ openssl s_client -proxy 127.0.0.1:8080 -connect sync.vaultbox.example:44307 -servername sync.vaultbox.example </dev/null 2>/dev/null | openssl x509 -noout -issuer
issuer=O = Example Trust, CN = Example Trust DV CA 1
```

Even through the proxy, the bypassed vault site presents a certificate from the **original public CA**. That's also how a user can check that "this site isn't being inspected".

## 6. Certificate pinning { #pinning }

With **certificate pinning**, an app **already carries** the knowledge that "this service only trusts this certificate (or this public key, or this CA)". The certificate an inspection proxy presents doesn't match, so the app refuses to connect. It comes in several forms:

- Building a hash of the public key (SPKI) into the app
- Allowing only particular intermediate or root CAs
- Using **only its own CA bundle** and ignoring the operating system trust store, as in this lab

It's common in mobile and desktop apps, and browsers pin some of their vendors' own services too. So companies that do TLS inspection keep a **list of pinned apps** as exemptions. Inspection vendors sometimes publish a list of "apps incompatible with inspection". Interestingly, with the same service it's common for **the dedicated app to fail because of pinning while the browser version gets inspected**. There are also features like this lab's `--bypassonfail` that automatically switch a failing combination to bypass.

For an investigator, that cuts two ways:

- The exemption list and the automatic-bypass log are **a list of inspection blind spots**. An attacker who imitates one of those domains or apps can slip past inspection.
- On the other hand, a record of a pinned app **repeatedly failing to connect** behind the inspection proxy is a clue that "that PC has that app installed".

### 6.1 HPKP: a web standard that's gone { #hpkp }

**HTTP Public Key Pinning (HPKP)**, the pinning standard for browsers, had servers announce in an HTTP header "only trust this key from now on". But it was no help if the first visit was already intercepted, and the risk of a single operational mistake locking a site out for a long time (and of attackers abusing it) was high, so it was hardly ever used. Chrome removed it in version 72 (2019) and Firefox followed later, so **no major browser supports it now**. Pinning inside apps is a separate matter.

## 7. Certificate Transparency { #certificate-transparency }

**Certificate Transparency (CT)** requires public CAs to put the certificates they issue into **append-only logs that anyone can read**. Certificates carry proof that they've been logged (an SCT), and browsers reject public certificates without one.

- Chrome has required CT for public certificates issued after 30 April 2018, Apple has a similar policy, and Firefox has enforced CT on desktop since version 135 (February 2025).
- CT is **not required for certificates issued by a root the company installed itself**. So TLS inspection proxies aren't blocked by CT.
- Conversely, if a **public CA is tricked** into issuing a fake certificate, as in 2011, it ends up in the CT logs where the domain owner can find it.

In investigations, CT logs (via search services such as crt.sh) are a **passive source**. You can find out when, by which CA and with which set of names a suspicious domain's certificate was issued, without ever connecting to the other server (Lesson 5.5's "certificate issued the day before", and OPSEC in Lesson 5.10).

## 8. Law, privacy and scope { #legal }

TLS inspection is more a question of **law and trust** than of technology.

- Sites such as banking, health and personal email are encrypted **because they carry personal information**. Inspecting them means the company sees staff members' private information.
- So companies usually set **category-based exemptions** (finance, health and so on), tell staff in advance (policy, consent) and review it with legal and privacy. Laws on the privacy of communications and personal information differ from country to country, so check rather than going on general principles.
- Many companies apply deep inspection and full capture only to **the most important segments** (server management networks, research areas and so on) rather than inspecting everything, which narrows the scope and the risk.
- The inspection device itself becomes **the place where the most sensitive data collects**. Protect the decrypted pcaps and the proxy root's private key as evidence and as secrets. If the root private key leaks, someone can mint fake certificates for every company PC.
- Performance matters too. Encrypting and decrypting is expensive, so doing it at scale needs dedicated hardware or a cloud service.

## 9. What's left when you can't decrypt { #when-encrypted }

Even when there's no inspection, or a connection is exempt and can't be decrypted, there's plenty you can still do. It's what we've covered in Part 5 so far:

- **Handshake fields**: SNI, version, cipher suites, certificates (TLS 1.2), JA3 and JA4 (Lessons 5.2–5.5)
- **NetFlow**: who, when and how much, regardless of content (Part 3)
- **Protocol analysis and reversing**: leads for breaking the encryption through implementation flaws (weak keys, hard-coded keys) (Lessons 5.8–5.9)
- **Endpoint logs**: encryption ends at both endpoints, so client and server logs are in plaintext

It's more accurate to think of encryption not as making investigations "harder" but as **changing where you look**.

## 10. Updates as of 2026 { #updates-2026 }

- **[Supplement] ECH and inspection proxies**: ECH (Lesson 5.2) hides the SNI, which defeats domain-based policy on **devices that don't terminate the connection (transparent devices)**. Inspection proxies that terminate and re-establish the connection are reported to be less affected. Companies with transparent devices sometimes block ECH connections, or turn ECH off on managed PCs with Chrome and Edge's `EncryptedClientHelloEnabled` policy or Firefox's policy for disabling ECH.
- **[Supplement] TLS 1.3 and server private keys**: there used to be an approach where you loaded the server's private key into a device and passively decrypted inbound traffic, but that's impossible with TLS 1.3 (forward secrecy every time; see Lesson 5.4). So inbound traffic is now decrypted at the termination point (load balancer and so on) or with key logs instead.
- **[Supplement] PolarProxy 2.0**: in 2.0.2 (September 2026) you can supply command-line options as environment variables (list them with `--helpenv`) and send outbound connections through a SOCKS proxy (`--connect socks5:HOST:PORT`). The free edition decrypts up to 10 GB or 10,000 TLS sessions a day, after which it just passes traffic through without decrypting.

## 11. Summary { #summary }

- Most defensive devices are blind in the face of encryption. What's left is **going after weaknesses** (weak keys, key exchange) and **terminating and decrypting between the endpoints** (TLS inspection). Modern TLS blocks downgrades.
- TLS inspection works because **the company controls the trust store**. An intercepted connection has a different **issuer, serial number, public key and fingerprint**, even though the name and dates can be identical.
- Outside the proxy, **every PC looks like the proxy's single fingerprint**, and only bypassed connections send the original fingerprint. What links the two legs is the **proxy log**.
- **Bypassed connections aren't in the decrypted pcap.** Pinned apps and privacy exemptions are inspection blind spots.
- HPKP is gone, and CT watches public certificates but **company roots are exempt**. CT logs are a passive source for investigations.

## Review questions { #review }

**Question 1. (Spotting an intercepted connection)** A staff member says, "I clicked the padlock on the bank's site and the name and dates were right." How do you check whether that connection was inspected?

??? success "Answer and explanation"
    Like PolarProxy's default mode, an inspection device can copy the name, SAN list and validity period exactly. Look at the **issuer** (is it the company inspection CA?) and the **fingerprint** (does it match the certificate you get directly from another network?). A chain that's just a leaf ending at the company root is also a clue. If banking is in a category-based exemption, you'll see the original public CA as the issuer (lab section 5.6).

**Question 2. (An alert on the outside)** The internet-exit sensor catches HTTPS to an IP on a threat intel list, but every source is the proxy's address. How do you find which PC it was?

??? success "Answer and explanation"
    Find the line in the **proxy's flow log** by outside 5-tuple (proxy address and port ↔ that IP:443) and time, then take the PC's address from the **inside 5-tuple** on the same line (lab section 5.4). Without that log you'd have to search the proxy access log by time and domain, which is far less precise. That's why the retention period for proxy logs matters.

**Question 3. (Gaps in the decrypted pcap)** In the decrypted pcap, one PC has no HTTPS at all between 17:00 and 17:30. Can you write "it didn't use HTTPS during that time"?

??? success "Answer and explanation"
    **No.** By default, bypassed connections (category exemptions, automatic bypasses for pinned apps) aren't kept in the decrypted pcap. Check the proxy flow log and the outside capture or NetFlow for bypassed connections. If you do write something, go no further than "there were no connections that were subject to decryption".

**Question 4. (Pinned apps)** Apps that use pinning avoid inspection. Does that favour attackers, or are they useful to investigators too?

??? success "Answer and explanation"
    Both. The exemption list is an **inspection blind spot**, so an attacker who imitates one of those domains or an app's fingerprint can hide more easily. But the **repeated handshake failures** (`unknown_ca` and so on) that pinned apps leave behind the inspection proxy tell you which apps are installed on a PC. Review the automatic-bypass log regularly to confirm that each bypassed domain really belongs to that app.

**Question 5. (CT)** "Now there's CT, company inspection proxies will soon be blocked." Is that right?

??? success "Answer and explanation"
    **No.** Browsers' CT requirements apply to certificates issued by **public CAs**, not to certificates issued by a root the company installed itself. What CT stops is fake certificates made by tricking or compromising a public CA.

**Question 6. (The root's dates)** The inspection root certificate's validity starts three years ago. Can you say "inspection has been running for three years"?

??? success "Answer and explanation"
    **No.** In the lab, PolarProxy set the start date of a freshly made root to three years earlier. Whoever creates a certificate can set its dates to anything. Establish when inspection was introduced from change-management records, when that root was added to PC trust stores (Group Policy records and so on) and when the proxy logs start.

## References { #references }

- Tools used in the working environment: NETRESEC PolarProxy 2.0.2 (linux-x64, SHA-256 `d5edfcee...14d89a` verified), curl 8.5.0 with OpenSSL 3.0.13, Python 3.13, tshark 4.2.2. Output was produced on the afternoon of 14 December 2026 (KST).
- NETRESEC, [PolarProxy](https://www.netresec.com/?page=PolarProxy) (options, licence and free-edition limits). Checked: 14 December 2026.
- RFC 8446, [The Transport Layer Security (TLS) Protocol Version 1.3](https://www.rfc-editor.org/rfc/rfc8446) (section 4.1.3, downgrade protection). Checked: 14 December 2026.
- RFC 7507, [TLS Fallback Signaling Cipher Suite Value (SCSV)](https://www.rfc-editor.org/rfc/rfc7507). Checked: 14 December 2026.
- RFC 6962, [Certificate Transparency](https://www.rfc-editor.org/rfc/rfc6962). Checked: 14 December 2026.
- Chrome for Developers, [Deprecations and removals in Chrome 72](https://developer.chrome.com/blog/chrome-72-deps-rems) (HPKP removal). Checked: 14 December 2026.
- Mozilla dev-security-policy, [Certificate Transparency is now enforced in Firefox on desktop platforms starting with version 135](https://groups.google.com/a/mozilla.org/g/dev-security-policy/c/OagRKpVirsA) (locally installed roots don't need CT). Checked: 14 December 2026.
- Chaser Systems, [Disabling Encrypted ClientHello in Google Chrome, and why](https://chasersystems.com/blog/disabling-encrypted-clienthello-in-google-chrome-and-why/) (transparent devices and ECH, `EncryptedClientHelloEnabled`). Checked: 14 December 2026.
- In this series: [Lesson 1.3](../part-1/proxy-logs.md) (proxy logs), [Lesson 5.2](tls-handshake.md) (certificates and ECH), [Lesson 5.4](tls-decryption.md) (conditions for decryption), [Lesson 5.5](lab-tls-profiling.md) (fingerprint baselines), [Lesson 5.6](mitm.md) (MITM attacks).

!!! note "About this page"
    These are personal study notes, rewritten from a range of learning materials. The lab was run with the scripts on this page; only the parts marked **(Illustrative output)** were constructed for explanation. The case, names and addresses are hypothetical.
