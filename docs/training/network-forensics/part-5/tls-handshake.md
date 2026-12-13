---
title: "5.2 — Reading the TLS handshake: Client Hello, Server Hello, certificates, TLS 1.3 and ECH"
tags:
  - training
  - network-forensics
  - tls
  - encryption
---

# 5.2 — Reading the TLS handshake: Client Hello, Server Hello, certificates, TLS 1.3 and ECH { #tls-handshake }

!!! abstract "What this lesson covers"
    - What you **can** and **can't** see in HTTPS before encryption kicks in
    - How the TLS 1.2 and TLS 1.3 handshakes compare
    - Reading the **Client Hello**: three version fields, the Random, the cipher suite list, and extensions (SNI, ALPN, supported_groups, key_share, supported_versions)
    - Reading the **Server Hello**: the version, cipher suite and key exchange group the server picked
    - Reading **certificates**: subject (CN) and SAN, issuer, serial number, validity, fingerprint, and the certificate chain
    - **[Changed]** In TLS 1.3 the certificate is encrypted, so it doesn't show up in a pcap / **[Changed]** ECH (RFC 9849, March 2026) and post-quantum hybrid key exchange / **[Changed]** shorter maximum certificate lifetimes (200 days → 47 days)
    - **[Correction]** The Client Hello's "GMT Unix Time" isn't a time any more
    - Lab: read seven TLS connections in a six-second capture from one PC, and find a **self-signed certificate left at its defaults** and **two servers sharing one certificate** (hands-on)

!!! note "Lab environment and conventions"
    I added virtual addresses to the loopback interface in this working environment (Ubuntu 24.04) and made real TLS connections, with Go 1.24 `net/http` and OpenSSL 3.0.13 `s_server` as servers, and curl 8.5.0 (OpenSSL), Go 1.24 and the Python 3.13 `ssl` module as clients. Capture was done with tcpdump and analysis with tshark 4.2.2 and OpenSSL. To make it look like real Ethernet, I dropped the loopback MTU to 1500 and turned off segmentation offload (TSO/GSO). **(Lab output)** was produced on the morning of 14 December 2026 (KST). The case is **(hypothetical)**; names, addresses and certificates are all made up. Certificates and keys are generated fresh on every run, so if you repeat this yourself, values other than the serial numbers (fingerprints, Random and so on) will differ.

## 1. The situation: even without the content { #situation }

**(Hypothetical)** Before isolating the finance PC `FIN-WS07` (`10.10.6.41`) from Lesson 5.1, the security team grabbed a short capture of its traffic from a switch mirror port. Nearly all of it is **HTTPS**, so the content is encrypted.

That's no reason to give up. Before TLS starts encrypting, **the two sides agree on terms in a conversation (the handshake)** sent in the clear. It tells you "where the client wants to go", "which program (library) is connecting" and "who the server says it is". This lesson teaches you to read that conversation line by line, and the lab in section 9 reads a six-second capture from this PC.

## 2. What you can and can't see in HTTPS { #visible }

HTTPS is **HTTP wrapped in TLS**. The HTTP inside is exactly what you learnt in Part 2; it's just wrapped up so you can't see it directly.

| Visible | Not visible |
| --- | --- |
| The DNS lookup beforehand (unless DoH is in use) | HTTP method, URL path, query string |
| IP addresses, ports, TCP connection times and durations | Request and response headers (Host, User-Agent, Cookie and so on) |
| The whole Client Hello (SNI, supported lists, extensions) | Request and response bodies |
| The Server Hello (chosen version and cipher suite) | The certificate and the rest of the handshake in TLS 1.3 |
| The **certificate** and key exchange messages in TLS 1.2 and earlier | Renegotiation and rekeying messages (they happen inside the encrypted channel) |
| The **number, size and timing** of encrypted records | |

That last row matters. You can't see content, but you can see **size and timing**. Lesson 5.3 covers what you can do with that.

## 3. How the handshake flows { #flow }

### 3.1 TLS 1.2 { #flow-12 }

```mermaid
sequenceDiagram
    participant C as Client
    participant S as Server
    C->>S: Client Hello (supported versions, cipher suites, extensions, SNI)
    S->>C: Server Hello (chosen version and cipher suite)
    S->>C: Certificate (server certificate and chain), in the clear
    S->>C: Server Key Exchange (ECDHE public value + signature)
    S->>C: Server Hello Done
    C->>S: Client Key Exchange (client public value)
    C->>S: Change Cipher Spec, Finished (encrypted from here)
    S->>C: Change Cipher Spec, Finished
    C->>S: Application Data (encrypted HTTP)
```

In TLS 1.2 the handshake takes **two round trips**, and the **server certificate travels in the clear**. With RSA key exchange there's no Server Key Exchange, and the Client Key Exchange carries **a secret encrypted with the server's public key** (Lesson 5.1 section 7.1, Lesson 5.4).

### 3.2 TLS 1.3 { #flow-13 }

```mermaid
sequenceDiagram
    participant C as Client
    participant S as Server
    C->>S: Client Hello (+ key_share: key exchange public value sent up front)
    S->>C: Server Hello (+ key_share), the last thing in the clear
    S->>C: (encrypted) Encrypted Extensions, Certificate, Certificate Verify, Finished
    C->>S: (encrypted) Finished
    C->>S: Application Data
```

In TLS 1.3 the client puts its **key exchange public value (key_share) in the Client Hello up front**, so one round trip is enough. And from straight after the Server Hello, **everything is encrypted**, the certificate included. That's the biggest change for forensics (section 7).

**[Supplement] Compatibility mode can be confusing.** A TLS 1.3 connection still shows a `Change Cipher Spec` in Wireshark, and the encrypted handshake messages show up as `Application Data`. TLS 1.3 **dresses itself up to look like TLS 1.2** so that old middleboxes don't drop it as an unknown protocol (RFC 8446 Appendix D.4). So don't conclude "there's Application Data, so HTTP must already be flowing".

## 4. Reading the Client Hello { #client-hello }

### 4.1 Why there are three version fields { #versions }

A Client Hello has values called "version" in several places.

| Where | Common value | Meaning |
| --- | --- | --- |
| Version in the record header | `0x0301` (TLS 1.0) | Fixed for compatibility. Means almost nothing |
| Version in the Client Hello | `0x0303` (TLS 1.2) | Up to TLS 1.2, "the highest version I know". From TLS 1.3 it's **frozen** at 1.2 |
| **supported_versions extension** | `0x0304, 0x0303` | **The real list of supported versions.** This is where you check for TLS 1.3 |

The server works the same way. Even if the Server Hello's Version is `0x0303`, **if its supported_versions extension says `0x0304`, the connection is TLS 1.3**. No extension means TLS 1.2 or earlier.

### 4.2 The Random and the [Correction] "GMT Unix Time" { #random }

The Client Hello and the Server Hello each carry a 32-byte **Random**, which is mixed into the session keys. The original specification (up to TLS 1.2) said to fill the first four bytes with the current time, and Wireshark still decodes those four bytes as **"GMT Unix Time"**.

But because that could be abused to identify devices, the major TLS libraries have long since filled those four bytes **randomly** too. In the lab capture it comes out as 2057 (section 9.3). **Don't use this value as evidence of connection time or of the client's clock.** Judge timing from the capture device's timestamps.

### 4.3 The cipher suite list { #cipher-suites }

The client lists the **cipher suites** it can use, **in order of preference**. A suite's name describes a combination.

- TLS 1.2: `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` = **ECDHE** key exchange, **RSA** certificate for authentication, **AES-128-GCM** symmetric cipher, **SHA-256** hash
- TLS 1.3: `TLS_AES_128_GCM_SHA256` = just the symmetric cipher and hash. Key exchange is always (EC)DHE, and the certificate type is negotiated separately

What each suite means doesn't usually matter much in an investigation. What matters is **what's in the list and in what order**. The same library, version and settings give the same list. That makes the list a **fingerprint** of "which program connected" (JA3 and JA4 in Lesson 5.3). Modern libraries put safe suites first and tack older ones on the end for compatibility. Conversely, **a very short list, or one with only old suites**, points to a home-made tool or an old library.

**[Supplement] GREASE.** Chromium-based browsers deliberately slip **meaningless values** such as `0x0a0a` and `0x1a1a` into the suite and extension lists (RFC 8701). It's a way of checking that servers ignore values they don't know. The values change from connection to connection, so they're left out when calculating fingerprints.

### 4.4 Extensions { #extensions }

| Extension | Meaning | Forensic value |
| --- | --- | --- |
| **server_name (SNI)** | The host name the client wants | **The most important one.** Tells you which site, when one IP hosts many |
| application_layer_protocol_negotiation (ALPN) | The protocol to use inside (`h2`, `http/1.1`) | Browser-like or not, HTTP/2 or not |
| supported_versions | The real supported versions | Whether TLS 1.3 is supported |
| supported_groups | Curves and groups for key exchange | Part of the library fingerprint; post-quantum hybrid or not |
| key_share | (TLS 1.3) key exchange public values sent up front | Group type and size |
| signature_algorithms | Acceptable signature schemes | Part of the fingerprint |
| padding | Length padding | A habit of particular libraries |

**SNI** is defined in RFC 6066. For one web server to host several sites by name, it has to know which site's certificate to present **before** encryption starts, so the name goes into the Client Hello in the clear. That's why proxies, firewalls and Zeek can record the destination name of HTTPS connections.

**A missing SNI isn't automatically suspicious.** RFC 6066 **doesn't allow IP addresses** in SNI. So when you connect by IP, as in `https://192.0.2.77/`, even a perfectly normal client sends no SNI (section 9.9). That said, connecting to an ordinary named site without SNI is unusual, so weigh it alongside other clues.

## 5. Reading the Server Hello { #server-hello }

The server answers by **picking one item from each list** in the Client Hello.

- **Version**: the supported_versions extension (TLS 1.3) or the Version field (TLS 1.2 and earlier)
- **Cipher suite**: one from the client's list. Whether it follows the client's order or **its own priority** is down to server configuration. If the server picked what the client ranked second, the server's own priority was in play
- **Key exchange group** (TLS 1.3 key_share)

A server's choices are also consistent for a given library and configuration, so they can serve as a server-side fingerprint (JA3S in Lesson 5.3). Just remember that the same server can answer differently **depending on what the client offered**.

## 6. Reading certificates { #certificate }

### 6.1 Fields { #cert-fields }

| Field | Meaning | Forensic value |
| --- | --- | --- |
| Subject | Who the certificate belongs to. For the web, usually a host name in the CN (Common Name) | Confirms the destination. **But browsers ignore the CN** (see below) |
| **Subject Alternative Name (SAN)** | The list of names the certificate can vouch for | Can reveal **other domains run by the same operator** |
| Issuer | The certificate authority (CA) that signed it | Public CA, internal CA or self-signed |
| Serial Number | The number the issuer assigned | Unique within that issuer. Handy for searching |
| Validity | Not Before and Not After | When it was issued; the length hints at how it was issued |
| Fingerprint | A hash (SHA-256 etc.) of the whole certificate | **The most reliable value for tracking infrastructure** |

**SAN and CN.** Since 2017 (Chrome 58), Chrome has **only looked at the SAN and ignored the CN**, and other browsers do the same. So modern certificates always put names in the SAN. A SAN can hold many names, and CDN or hosting certificates sometimes list dozens. Occasionally the SAN on a suspicious server's certificate reveals **the attacker's other domains**.

**Serial numbers and fingerprints. [Supplement]** A serial number is unique **only within one issuer**. Anyone can put any number on a self-signed certificate (and many tools share the same default), so matching serials alone don't make two certificates the same. To check **whether two servers use the same certificate**, compare the **SHA-256 fingerprint** of the whole certificate. The same fingerprint means the same key and the same certificate. That lets you tie together infrastructure that keeps changing IPs, such as fast flux, or attackers who reuse one key across several servers.

**Validity. [Changed]** The length of the validity period hints at how a certificate was issued. Let's Encrypt has issued **90-day** certificates since 2015 (still the default as of December 2026), and you can opt for **6-day** short-lived certificates. It plans to cut its maximum to **45 days** by February 2028. Industry-wide, under the CA/Browser Forum's decision (SC-081), the maximum lifetime of public certificates drops to **200 days from 15 March 2026**, 100 days from 15 March 2027 and **47 days from 15 March 2029**. So the old rule of thumb "90 days means Let's Encrypt" doesn't hold up well any more; check the Issuer field. On the other hand, a **ten-year self-signed certificate** stands out, because no public CA can issue that.

### 6.2 The certificate chain { #chain }

The server sends its own certificate along with **intermediate CA certificates**. Together they're the **certificate chain**. The client starts from the **list of root CAs** built into its operating system or browser, works down the chain checking signatures, and finally checks that **the name it wanted is in the SAN**. The client already has the root, so it usually isn't sent.

If validation fails, a browser shows a warning, and a program sends a **TLS Alert** (such as `unknown_ca` or `bad_certificate`) and drops the connection. If the alert falls in the cleartext part around the Server Hello, it shows up in the pcap (section 9.9). If the user clicks through a warning, that leaves no trace on the network.

### 6.3 Certificates left at their defaults { #default-cert }

Servers an attacker has thrown up in a hurry often present self-signed certificates with the tool's **defaults** still in place. A certificate knocked up quickly with OpenSSL has the organisation `Internet Widgits Pty Ltd` and the state `Some-State`, which is the classic example. Values like these, and a CN such as `localhost` that has nothing to do with any real name, make good search terms in their own right. Of course, development servers and internal appliances use the same defaults, so look at who connected and when as well.

## 7. [Changed] What's different in TLS 1.3 { #tls13-changes }

- **You can't see the certificate.** In TLS 1.3 the Certificate message is encrypted. So collecting certificates from a pcap or Zeek's `x509.log` doesn't work for TLS 1.3 connections. There are three alternatives.
    - Use the **SNI** to learn the destination, then look up public certificates issued for that name in **Certificate Transparency (CT) logs** (crt.sh and the like) (Lesson 5.7).
    - **Connect to the server yourself** and fetch its certificate. But connecting to an attacker's server from an investigator's IP **can tip them off** (Lesson 5.10, OPSEC).
    - Use records from the endpoint or a TLS-intercepting proxy (Lesson 5.7).
- **RSA key transport and static DH are gone.** Every connection has forward secrecy (Lesson 5.1).
- **Session resumption (PSK) and 0-RTT.** Reconnecting clients can shorten the handshake using keys from an earlier session, and can even send data in the first packet. In that case there's no certificate exchange at all.

## 8. Hiding SNI: ECH { #ech }

SNI is in the clear, so anyone watching (us, but also censors) can see the destination. **ECH (Encrypted Client Hello)**, designed to stop that, became a standard as **RFC 9849** in March 2026 (it was called ESNI in its draft days).

ECH builds the Client Hello in two layers. The outer Client Hello carries only a public name (such as the CDN's front name) in the clear, and **the inner Client Hello, with the real SNI and extensions, is encrypted** and placed in the `encrypted_client_hello` extension. The public key used for that encryption is fetched in advance through a DNS **HTTPS record**.

What it means for forensics:

- Only the outer SNI is visible, so you can't tell **which site behind a CDN** the client went to. Countless sites on the same CDN all look like one name.
- The public key comes from DNS, so **DNS logs (especially HTTPS record lookups)** become more important. Then again, if DNS is encrypted with DoH, that disappears too.
- Corporate networks often switch ECH off by policy (browser policy) or use TLS interception (Lesson 5.7).

## 9. Lab: reading a six-second capture from one PC { #lab }

### 9.1 Lab data { #lab-data }

These scripts set up a PKI (a fake public chain, an internal CA and a self-signed certificate), four servers and four kinds of client, and capture the result. You'll need root, Go 1.24, OpenSSL, curl, tcpdump, iproute2 and ethtool.

??? example "pki52.sh — build the certificates"
    ```sh
    #!/bin/sh
    # Build the lab PKI: a public-style chain for shop.example, an internal CA for portal.corp.example,
    # and a self-signed certificate left at OpenSSL defaults for the suspicious server.
    set -e
    cd "$(dirname "$0")/../pki"
    o() { openssl "$@" 2>/dev/null; }
    # public-style chain: root -> issuing CA -> leaf
    o req -x509 -newkey rsa:2048 -nodes -keyout root.key -out root.pem -days 3650 -subj "/C=US/O=Example Trust Services/CN=Example Root CA X1" -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"
    o req -newkey rsa:2048 -nodes -keyout ica.key -out ica.csr -subj "/C=US/O=Example Trust Services/CN=Example Issuing CA R7"
    printf "basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n" > ica.ext
    o x509 -req -in ica.csr -CA root.pem -CAkey root.key -set_serial 0x7a01 -days 1825 -extfile ica.ext -out ica.pem
    o req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout shop.key -out shop.csr -subj "/CN=shop.example"
    printf "subjectAltName=DNS:shop.example,DNS:www.shop.example,DNS:static.shop.example,DNS:pay.shop-partner.example\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n" > shop.ext
    o x509 -req -in shop.csr -CA ica.pem -CAkey ica.key -set_serial 0x04d2a9c35b17e8f0 -days 90 -extfile shop.ext -out shop.pem
    cat shop.pem ica.pem > shop-chain.pem
    # internal CA
    o req -x509 -newkey rsa:2048 -nodes -keyout corp-ca.key -out corp-ca.pem -days 3650 -subj "/O=Corp Example/CN=Corp Internal CA" -addext "basicConstraints=critical,CA:TRUE"
    o req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout portal.key -out portal.csr -subj "/O=Corp Example/CN=portal.corp.example"
    printf "subjectAltName=DNS:portal.corp.example\nextendedKeyUsage=serverAuth\n" > portal.ext
    o x509 -req -in portal.csr -CA corp-ca.pem -CAkey corp-ca.key -set_serial 0x1001 -days 365 -extfile portal.ext -out portal.pem
    # suspicious server: self-signed, OpenSSL default organisation, RSA key
    o req -x509 -newkey rsa:2048 -nodes -keyout c2.key -out c2.pem -days 3650 -set_serial 0x3e8 -subj "/C=AU/ST=Some-State/O=Internet Widgits Pty Ltd/CN=localhost"
    cat root.pem ica.pem corp-ca.pem > trust.pem
    ls
    ```

??? example "srv52.go, cli52.go — Go server and client"
    ```go
    // srv52: a tiny HTTPS server for the lab. Usage: srv52 <addr> <chain.pem> <key.pem> <maxver 12|13>
    package main

    import (
    	"crypto/tls"
    	"fmt"
    	"net/http"
    	"os"
    )

    func main() {
    	cert, err := tls.LoadX509KeyPair(os.Args[2], os.Args[3])
    	if err != nil {
    		panic(err)
    	}
    	max := uint16(tls.VersionTLS13)
    	if os.Args[4] == "12" {
    		max = tls.VersionTLS12
    	}
    	srv := &http.Server{
    		Addr: os.Args[1],
    		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, MaxVersion: max,
    			NextProtos: []string{"http/1.1"}},
    		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
    			fmt.Fprintf(w, "hello from %s, you asked for %s\n", r.Host, r.URL.Path)
    		}),
    	}
    	panic(srv.ListenAndServeTLS("", ""))
    }
    ```

    ```go
    // cli52: an HTTPS client built with Go's standard library. Usage: cli52 <url> <trust.pem>
    package main

    import (
    	"crypto/tls"
    	"crypto/x509"
    	"fmt"
    	"io"
    	"net"
    	"net/http"
    	"os"
    )

    func main() {
    	pool := x509.NewCertPool()
    	pem, _ := os.ReadFile(os.Args[2])
    	pool.AppendCertsFromPEM(pem)
    	d := &net.Dialer{}
    	if src := os.Getenv("SRC"); src != "" { // bind a source address so the lab looks like a workstation
    		d.LocalAddr = &net.TCPAddr{IP: net.ParseIP(src)}
    	}
    	c := &http.Client{Transport: &http.Transport{DialContext: d.DialContext, TLSClientConfig: &tls.Config{RootCAs: pool}}}
    	r, err := c.Get(os.Args[1])
    	if err != nil {
    		fmt.Println("error:", err)
    		os.Exit(1)
    	}
    	b, _ := io.ReadAll(r.Body)
    	fmt.Printf("%s %s %s", r.Proto, r.Status, b)
    	if r.TLS != nil {
    		fmt.Printf("tls version=%x cipher=%s\n", r.TLS.Version, tls.CipherSuiteName(r.TLS.CipherSuite))
    	}
    }
    ```

??? example "imp52.py — a stand-in for a suspicious program"
    ```python
    #!/usr/bin/env python3
    """A stand-in for an implant's HTTPS check-in: connects by IP, sends no SNI, offers a short,
    old-fashioned cipher list and skips certificate checks. Usage: imp52.py <ip> <port> <count>"""
    import socket, ssl, sys, time
    ip, port, n = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_ciphers("AES256-SHA:AES128-SHA:ECDHE-RSA-AES128-SHA:DES-CBC3-SHA")
    for i in range(n):
        with socket.create_connection((ip, port), source_address=("10.10.6.41", 0)) as raw:
            with ctx.wrap_socket(raw, server_hostname=None) as s:       # no SNI
                s.sendall(f"GET /cfg?id=FIN-WS07&seq={i} HTTP/1.1\r\nHost: {ip}\r\nUser-Agent: Mozilla/5.0\r\n"
                          "Connection: close\r\n\r\n".encode())
                while s.recv(4096):
                    pass
        time.sleep(1)
    ```

??? example "cap52.sh — start the servers and capture"
    ```sh
    #!/bin/sh
    # Start the lab servers on loopback addresses, capture, run the clients, stop.
    cd "$(dirname "$0")/.."
    unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY all_proxy ALL_PROXY
    for a in 10.10.6.41 203.0.113.10 198.51.100.20 192.0.2.77 192.0.2.78; do ip addr add $a/32 dev lo 2>/dev/null; done
    grep -q shop.example /etc/hosts || printf "203.0.113.10 portal.corp.example\n198.51.100.20 shop.example\n198.51.100.20 www.shop.example\n" >> /etc/hosts
    P=pki
    go/srv52 203.0.113.10:443 $P/portal.pem $P/portal.key 13 & S1=$!
    go/srv52 198.51.100.20:443 $P/shop-chain.pem $P/shop.key 12 & S2=$!
    openssl s_server -quiet -accept 192.0.2.77:8443 -cert $P/c2.pem -key $P/c2.key -www -tls1_2 & S3=$!
    openssl s_server -quiet -accept 192.0.2.78:8443 -cert $P/c2.pem -key $P/c2.key -www -tls1_2 & S4=$!
    sleep 1
    tcpdump -q -i lo -s 0 -w tls52.pcap 'tcp port 443 or tcp port 8443' 2>/dev/null & T=$!
    sleep 1
    # 1 curl (OpenSSL) -> internal portal, TLS 1.3
    curl -s --interface 10.10.6.41 --cacert $P/trust.pem https://portal.corp.example/home; sleep 1
    # 2 curl -> shop, server only speaks TLS 1.2
    curl -s --interface 10.10.6.41 --cacert $P/trust.pem https://www.shop.example/basket; sleep 1
    # 3 Go client -> internal portal (post-quantum hybrid key share)
    SRC=10.10.6.41 go/cli52 https://portal.corp.example/news $P/trust.pem; sleep 1
    # 4 implant stand-in -> 192.0.2.77 x2, then 192.0.2.78 x1
    python3 scripts/imp52.py 192.0.2.77 8443 2 >/dev/null
    python3 scripts/imp52.py 192.0.2.78 8443 1 >/dev/null
    # 5 a person tries the same server in a browser-like client: certificate rejected
    curl -s --interface 10.10.6.41 --cacert $P/trust.pem https://192.0.2.77:8443/ ; echo "curl exit=$?"
    sleep 1
    kill $T; sleep 1; kill $S1 $S2 $S3 $S4 2>/dev/null; wait 2>/dev/null
    ```

First, the hash, basic details and the list of TCP connections (the two numbers on the right are frames and bytes).

**(Lab output)**

```text
$ sha256sum tls52.pcap | cut -c1-16
6382bf9947b9e167
$ capinfos -c -a -e tls52.pcap | tail -3
Number of packets:   116
First packet time:   2026-12-13 22:47:28.448249
Last packet time:    2026-12-13 22:47:34.538667
$ tshark -r tls52.pcap -q -z conv,tcp | awk 'NR>5 && /<->/ {print $1, $2, $3, $10, $11}'
10.10.6.41:35081 <-> 192.0.2.77:8443 19 7543
10.10.6.41:53073 <-> 192.0.2.77:8443 19 7543
10.10.6.41:47945 <-> 192.0.2.78:8443 19 7543
10.10.6.41:57379 <-> 203.0.113.10:443 18 5180
10.10.6.41:53776 <-> 198.51.100.20:443 17 4016
10.10.6.41:40182 <-> 203.0.113.10:443 15 3094
10.10.6.41:45760 <-> 192.0.2.77:8443 9 2462
```

Seven TCP connections in six seconds: three on 443 (`203.0.113.10` twice, `198.51.100.20` once) and four on 8443 (`192.0.2.77` three times, `192.0.2.78` once). Three of the 8443 connections have **exactly the same** frame and byte counts. The same program most likely did the same thing over and over.

### 9.2 The handshakes at a glance { #lab-overview }

**(Lab output)**

```text
$ tshark -r tls52.pcap -Y 'tls.handshake' -T fields -e frame.number -e ip.src -e ip.dst -e _ws.col.Info
4	10.10.6.41	203.0.113.10	Client Hello (SNI=portal.corp.example)
6	203.0.113.10	10.10.6.41	Server Hello, Change Cipher Spec, Application Data, Application Data, Application Data, Application Data, Application Data
19	10.10.6.41	198.51.100.20	Client Hello (SNI=www.shop.example)
21	198.51.100.20	10.10.6.41	Server Hello
22	198.51.100.20	10.10.6.41	Certificate, Server Key Exchange, Server Hello Done
25	10.10.6.41	198.51.100.20	Client Key Exchange, Change Cipher Spec, Encrypted Handshake Message
26	198.51.100.20	10.10.6.41	Change Cipher Spec, Encrypted Handshake Message
37	10.10.6.41	203.0.113.10	Client Hello (SNI=portal.corp.example)
40	203.0.113.10	10.10.6.41	Server Hello, Change Cipher Spec, Application Data
54	10.10.6.41	192.0.2.77	Client Hello
56	192.0.2.77	10.10.6.41	Server Hello, Certificate, Server Hello Done
58	10.10.6.41	192.0.2.77	Client Key Exchange, Change Cipher Spec, Encrypted Handshake Message
59	192.0.2.77	10.10.6.41	New Session Ticket, Change Cipher Spec, Encrypted Handshake Message
73	10.10.6.41	192.0.2.77	Client Hello
75	192.0.2.77	10.10.6.41	Server Hello, Certificate, Server Hello Done
77	10.10.6.41	192.0.2.77	Client Key Exchange, Change Cipher Spec, Encrypted Handshake Message
78	192.0.2.77	10.10.6.41	New Session Ticket, Change Cipher Spec, Encrypted Handshake Message
92	10.10.6.41	192.0.2.78	Client Hello
94	192.0.2.78	10.10.6.41	Server Hello, Certificate, Server Hello Done
96	10.10.6.41	192.0.2.78	Client Key Exchange, Change Cipher Spec, Encrypted Handshake Message
97	192.0.2.78	10.10.6.41	New Session Ticket, Change Cipher Spec, Encrypted Handshake Message
111	10.10.6.41	192.0.2.77	Client Hello
113	192.0.2.77	10.10.6.41	Server Hello, Certificate, Server Key Exchange, Server Hello Done
```

- `203.0.113.10` (frames 4 and 6, 37 and 40): `Change Cipher Spec` and `Application Data` follow straight after the Server Hello. That's what **TLS 1.3** looks like. There's no Certificate.
- `198.51.100.20` (frames 19–26): Server Hello, Certificate, Server Key Exchange and Client Key Exchange each show separately: **TLS 1.2 with ECDHE**.
- `192.0.2.77/78` (frame 54 and others): the Client Hello has **no SNI**, and it goes straight to Client Key Exchange with no Server Key Exchange: **TLS 1.2 with RSA key transport**. We'll come back to this in Lesson 5.4.
- Frames 111 and 113: the same `192.0.2.77`, but this time there is a Server Key Exchange. That means a different client (section 9.9).

### 9.3 A closer look at the Client Hello { #lab-client-hello }

These are the important lines from the Client Hello in frame 4 (curl → `portal.corp.example`).

**(Lab output)**

```text
$ tshark -r tls52.pcap -Y 'frame.number==4' -O tls -V | grep -E 'Version:|GMT Unix|Cipher Suites \(|Cipher Suite: TLS_AES|Extension: |Server Name:|ALPN Next|Supported Version:|Group: x25519' | sed 's/^ *//' | head -40
Version: TLS 1.0 (0x0301)
Version: TLS 1.2 (0x0303)
GMT Unix Time: Oct 23, 2057 15:49:25.000000000 UTC
Cipher Suites (31 suites)
Cipher Suite: TLS_AES_256_GCM_SHA384 (0x1302)
Cipher Suite: TLS_AES_128_GCM_SHA256 (0x1301)
Extension: server_name (len=24) name=portal.corp.example
Server Name: portal.corp.example
Extension: ec_point_formats (len=4)
Extension: supported_groups (len=22)
Supported Group: x25519 (0x001d)
Extension: application_layer_protocol_negotiation (len=14)
ALPN Next Protocol: h2
ALPN Next Protocol: http/1.1
Extension: encrypt_then_mac (len=0)
Extension: extended_master_secret (len=0)
Extension: post_handshake_auth (len=0)
Extension: signature_algorithms (len=42)
Extension: supported_versions (len=5) TLS 1.3, TLS 1.2
Supported Version: TLS 1.3 (0x0304)
Supported Version: TLS 1.2 (0x0303)
Extension: psk_key_exchange_modes (len=2)
Extension: key_share (len=38) x25519
Key Share Entry: Group: x25519, Key Exchange length: 32
Group: x25519 (29)
Extension: padding (len=174)
```

- Versions: the record says `0x0301` and the Client Hello says `0x0303`, but **supported_versions includes TLS 1.3**.
- **GMT Unix Time is 2057.** As section 4.2 said, it's random.
- 31 cipher suites, with the three TLS 1.3 suites first.
- SNI `portal.corp.example`, ALPN `h2` and `http/1.1`, and a single `x25519` key_share.
- The `padding` extension at the end is OpenSSL's habit of padding the Client Hello past a certain size.

### 9.4 Comparing Server Hellos { #lab-server-hello }

**(Lab output)**

```text
$ tshark -r tls52.pcap -Y 'tls.handshake.type==2' -T fields -e frame.number -e ip.src -e tls.record.version -e tls.handshake.version -e tls.handshake.extensions.supported_version -e tls.handshake.ciphersuite -e tls.handshake.extensions_key_share_group -E header=y
frame.number	ip.src	tls.record.version	tls.handshake.version	tls.handshake.extensions.supported_version	tls.handshake.ciphersuite	tls.handshake.extensions_key_share_group
6	203.0.113.10	0x0303,0x0303,0x0303,0x0303,0x0303,0x0303,0x0303	0x0303	0x0304	0x1301	29
21	198.51.100.20	0x0303	0x0303		0xc02b	
40	203.0.113.10	0x0303,0x0303,0x0303	0x0303	0x0304	0x1301	4588
56	192.0.2.77	0x0303,0x0303,0x0303	0x0303		0x0035	
75	192.0.2.77	0x0303,0x0303,0x0303	0x0303		0x0035	
94	192.0.2.78	0x0303,0x0303,0x0303	0x0303		0x0035	
113	192.0.2.77	0x0303,0x0303,0x0303,0x0303	0x0303		0xc030	
```

`tls.handshake.version` is `0x0303` across the board, but only frames 6 and 40, **where supported_version is `0x0304`**, are TLS 1.3. The rest are TLS 1.2.

In frame 21 (`shop.example`) the server picked `0xc02b` (ECDHE-ECDSA-AES128-GCM-SHA256). In curl's list `0xc02c` (AES256) came first, so you can tell **the server chose by its own priority** (Go puts AES-128-GCM first when AES hardware acceleration is available).

In frame 40 the key_share group is `4588` (0x11ec), which is **X25519MLKEM768** (section 9.7).

### 9.5 Pulling out a TLS 1.2 certificate { #lab-cert }

Frame 22 holds two certificates (the server certificate and the intermediate CA). I used tshark to look at the SAN and serial numbers, then exported the first certificate as a DER file and read it with OpenSSL.

**(Lab output)**

```text
$ tshark -r tls52.pcap -Y 'frame.number==22' -T fields -e tls.handshake.certificate_length -e x509af.serialNumber -e x509ce.dNSName -E occurrence=a -E aggregator=,
734,895	04d2a9c35b17e8f0,7a01	shop.example,www.shop.example,static.shop.example,pay.shop-partner.example
$ tshark -r tls52.pcap -Y 'frame.number==22' -T fields -e tls.handshake.certificate -E occurrence=f | xxd -r -p > shop-leaf.der; openssl x509 -inform DER -in shop-leaf.der -noout -subject -issuer -serial -dates -ext subjectAltName -fingerprint -sha256
subject=CN = shop.example
issuer=C = US, O = Example Trust Services, CN = Example Issuing CA R7
serial=04D2A9C35B17E8F0
notBefore=Dec 13 22:45:46 2026 GMT
notAfter=Mar 13 22:45:46 2027 GMT
X509v3 Subject Alternative Name: 
    DNS:shop.example, DNS:www.shop.example, DNS:static.shop.example, DNS:pay.shop-partner.example
sha256 Fingerprint=5A:80:47:CC:86:9B:CE:89:20:C2:F3:94:90:B9:1A:23:DD:14:71:33:FB:B4:6A:87:1E:C3:82:06:D8:B8:78:F1
```

- Chain: `shop.example` ← `Example Issuing CA R7` (serial `7a01`). The root wasn't sent.
- The SAN holds four names. One of them, `pay.shop-partner.example`, is **a different domain**. That can be a lead pointing to the same operator (or the same payment provider).
- Validity of 90 days.
- The SHA-256 fingerprint is the value you use to find this certificate in other records (CT logs, other sensors).

Export certificates like this and you have evidence of **what was presented at the time**, even if the server changes its certificate later. In Wireshark you can right-click the Certificate entry and use **Export Packet Bytes** to save a `.der` (Lesson 1.13).

### 9.6 In TLS 1.3 the certificate is hidden { #lab-tls13-cert }

**(Lab output)**

```text
$ tshark -r tls52.pcap -Y 'tls.handshake.type==11' -T fields -e frame.number -e ip.src -e tcp.srcport
22	198.51.100.20	443
56	192.0.2.77	8443
75	192.0.2.77	8443
94	192.0.2.78	8443
113	192.0.2.77	8443
$ tshark -r tls52.pcap -Y 'ip.addr==203.0.113.10 && tls' -T fields -e frame.number -e ip.src -e tls.record.content_type -e tls.record.length -e tls.record.opaque_type -E occurrence=a | head -8
4	10.10.6.41	22	512	
6	203.0.113.10	22,20	122,1,38,689,95,53,139	23,23,23,23,23
8	10.10.6.41	20	1,53	23
9	10.10.6.41		103	23
11	203.0.113.10		186	23
12	10.10.6.41		19	23
14	203.0.113.10		19	23
36	10.10.6.41			
```

Certificate messages (handshake type 11) only come from `198.51.100.20` and `192.0.2.77/78`. There's none from `203.0.113.10`, which is TLS 1.3. In frame 6 of the second command, the record types are `22` (Handshake, the Server Hello) and `20` (Change Cipher Spec), followed by **nothing but `23` (Application Data)**, five of them. Encrypted Extensions, Certificate, Certificate Verify and Finished are encrypted inside those. The only way to tell who this server is is the **SNI** (`portal.corp.example`).

### 9.7 Post-quantum hybrid key exchange { #lab-pq }

The Go 1.24 client (the third connection) puts **X25519MLKEM768** in its key_share.

**(Lab output)**

```text
$ tshark -r tls52.pcap -Y 'tcp.stream==2 && tcp.len>0' -T fields -e frame.number -e ip.src -e tcp.len -e _ws.col.Info | head -4
36	10.10.6.41	1448	[TCP segment of a reassembled PDU]
37	10.10.6.41	33	Client Hello (SNI=portal.corp.example)
40	203.0.113.10	1448	Server Hello, Change Cipher Spec, Application Data
41	203.0.113.10	654	Application Data, Application Data, Application Data
$ tshark -r tls52.pcap -Y 'frame.number==37' -T fields -e tls.handshake.length -e tls.handshake.extensions_key_share_group -e tls.handshake.extensions_key_share_key_exchange_length -E occurrence=a
1472	4588,29	1216,32
$ tshark -r tls52.pcap -Y 'frame.number==40' -T fields -e tls.handshake.extensions_key_share_group -e tls.handshake.extensions_key_share_key_exchange_length
4588	1120
```

- The Client Hello is 1,472 bytes, so it's split across **two** TCP segments (1,448 + 33 bytes). Frame 36 only shows as `[TCP segment of a reassembled PDU]`; the Client Hello doesn't appear **until frame 37**.
- The key_share has two groups: `4588` (X25519MLKEM768, 1,216 bytes) and `29` (x25519, 32 bytes).
- The server (Go 1.24) answered with X25519MLKEM768 too (1,120 bytes).

**[Caution]** Tools that judge a connection from one segment can miss a Client Hello like this: kit or scripts that pull the SNI from the first packet only, or filters that only keep packets with a small `tcp.len`. When Chrome switched post-quantum key exchange on by default in 2024, problems were genuinely reported with some security appliances and servers that assumed the Client Hello would fit in one segment. Check that your analysis tools do **TCP reassembly**.

**[Supplement] An illusion caused by offload.** When you capture on the sending host itself, NIC segmentation offload (TSO/GSO) can produce frames **larger** than the MTU. In this lab, the Client Hello was first captured as a single 1,547-byte frame. On a real wire it travels split. Always record where a capture was taken (Lesson 1.11).

### 9.8 The suspicious server { #lab-suspicious }

Start with the Client Hellos on the four 8443 connections.

**(Lab output)**

```text
$ tshark -r tls52.pcap -Y 'tls.handshake.type==1 && tcp.dstport==8443' -T fields -e frame.number -e ip.dst -e tls.handshake.extensions_server_name -e tls.handshake.cipher_suites_length -e tls.handshake.ciphersuite -E occurrence=a -E aggregator=,
54	192.0.2.77		6	0x0035,0x002f,0xc013
73	192.0.2.77		6	0x0035,0x002f,0xc013
92	192.0.2.78		6	0x0035,0x002f,0xc013
111	192.0.2.77		62	0x1302,0x1303,0x1301,0xc02c,0xc030,0x009f,0xcca9,0xcca8,0xccaa,0xc02b,0xc02f,0x009e,0xc024,0xc028,0x006b,0xc023,0xc027,0x0067,0xc00a,0xc014,0x0039,0xc009,0xc013,0x0033,0x009d,0x009c,0x003d,0x003c,0x0035,0x002f,0x00ff
$ tshark -r tls52.pcap -Y 'tls.handshake.type==2 && tcp.srcport==8443' -T fields -e frame.number -e ip.src -e tls.handshake.ciphersuite
56	192.0.2.77	0x0035
75	192.0.2.77	0x0035
94	192.0.2.78	0x0035
113	192.0.2.77	0xc030
```

Frames 54, 73 and 92 have **no SNI** and **exactly three** cipher suites (`0x0035` AES256-SHA, `0x002f` AES128-SHA, `0xc013` ECDHE-RSA-AES128-SHA). All of them are CBC with SHA-1, and the first two use RSA key transport. That's nothing like an ordinary browser or curl (frame 111, with 31). The server took `0x0035`, the client's first choice, and the result is **a connection without forward secrecy**.

Now the certificate.

**(Lab output)**

```text
$ tshark -r tls52.pcap -Y 'tls.handshake.type==11 && tcp.srcport==8443' -T fields -e frame.number -e ip.src -e x509af.serialNumber -e x509sat.printableString -e x509sat.uTF8String -E occurrence=a -E aggregator=' | '
56	192.0.2.77	03e8		Some-State Internet Widgits Pty Ltd localhost Some-State Internet Widgits Pty Ltd localhost
75	192.0.2.77	03e8		Some-State Internet Widgits Pty Ltd localhost Some-State Internet Widgits Pty Ltd localhost
94	192.0.2.78	03e8		Some-State Internet Widgits Pty Ltd localhost Some-State Internet Widgits Pty Ltd localhost
113	192.0.2.77	03e8		Some-State Internet Widgits Pty Ltd localhost Some-State Internet Widgits Pty Ltd localhost
$ for f in 56 94; do tshark -r tls52.pcap -Y "frame.number==$f" -T fields -e tls.handshake.certificate | xxd -r -p | sha256sum | cut -c1-32; done
a073861ea644ad9fd6b3d43f9f45ab0d
a073861ea644ad9fd6b3d43f9f45ab0d
$ openssl x509 -in pki/c2.pem -noout -dates
notBefore=Dec 13 22:45:46 2026 GMT
notAfter=Dec 10 22:45:46 2036 GMT
```

- Subject and issuer are identical (`localhost`, `Internet Widgits Pty Ltd`, `Some-State`). It's a **self-signed certificate made with OpenSSL's defaults** (section 6.3).
- The SHA-256 hash of the certificate is **the same** on both IPs (`192.0.2.77` and `192.0.2.78`). The same key and certificate are on both servers. The serial number (`03e8`) alone couldn't tell you that, but with matching fingerprints you can group them as **infrastructure run by the same operator**.
- It's valid for **ten years**, which no public CA can issue.

### 9.9 A failed connection is evidence too { #lab-alert }

The last connection was curl going to `https://192.0.2.77:8443/`.

**(Lab output)**

```text
$ tshark -r tls52.pcap -Y 'tcp.stream==6 && tls' -T fields -e frame.number -e ip.src -e _ws.col.Info
111	10.10.6.41	Client Hello
113	192.0.2.77	Server Hello, Certificate, Server Key Exchange, Server Hello Done
115	10.10.6.41	Alert (Level: Fatal, Description: Unknown CA)
$ tshark -r tls52.pcap -Y 'tls.alert_message' -T fields -e frame.number -e ip.src -e tls.alert_message.level -e tls.alert_message.desc
29	10.10.6.41		
31	198.51.100.20		
65	192.0.2.77		
84	192.0.2.77		
103	192.0.2.78		
115	10.10.6.41	2	48
```

curl couldn't trust the certificate, so it sent a **fatal `Unknown CA` (48) alert** and hung up. The earlier alerts (frames 29, 31 and so on) are normal shutdowns (close_notify) inside the encrypted part, so you can't see what they say. Only alerts in the cleartext part can be read.

And this Client Hello (frame 111) **has no SNI** either, because it connected by IP (section 4.4). So "no SNI" alone doesn't make frames 54, 73 and 92 malicious; you need **the short suite list, the default certificate, the matching fingerprint and the repeating pattern** together. This connection shows that someone (perhaps the user, or another program) tried the same server with a browser-like client.

## 10. Interpreting it in a real investigation { #in-practice }

- **Check whether it's TLS 1.2 or 1.3 first**, using supported_versions. With 1.2 you can get the certificate as well; with 1.3, SNI plus size and timing are your main leads.
- **Pair SNI with DNS lookups.** A DNS query for the same name just before the connection is what you'd expect. If the client connected by IP with no SNI and there's no DNS lookup for that IP either, the address may have been baked into the program.
- **Use certificate fingerprints to group infrastructure.** The same fingerprint, the same SAN, or the same combination of defaults ties connections to different IPs and different times back to one operator. Fingerprints and SAN lists are also good indicators to share as threat intelligence (Lesson 5.11).
- **What's in a Client Hello hardly ever changes.** If an attacker changes IPs and domains but keeps the same tool, the Client Hello stays the same. That's where the fingerprinting in Lesson 5.3 starts.
- **Don't be fooled by "meaningless fields"** such as the time in the Random or the record version. Before interpreting a field, check that it still means something today.

## 11. Updates as of 2026 { #updates-2026 }

- **[Changed] ECH is standardised.** RFC 9849 (March 2026). Chrome and Firefox supported it before standardisation, and the big CDNs have it switched on. Corporate networks can turn it off by browser policy.
- **[Changed] Post-quantum hybrid key exchange is the default.** Major browsers and the Go 1.24+ standard library use X25519MLKEM768 by default. Expect bigger Client Hellos split across segments as the norm. The OpenSSL 3.0.13 and curl 8.5.0 in this lab don't send that group yet (OpenSSL supports it from 3.5).
- **[Changed] Shorter certificate lifetimes.** 200 days (March 2026) → 100 days (March 2027) → 47 days (March 2029). Certificates will change more often, so treat certificate fingerprints as **short-lived indicators** and use them alongside SAN lists and issuance patterns.
- **[Supplement] Groups that only show as numbers.** The tshark 4.2.2 used here didn't name group `4588` (0x11ec). When a tool doesn't know a name, look the number up in IANA's TLS Supported Groups registry (`0x11ec` = X25519MLKEM768).

## 12. Summary { #summary }

- The start of a TLS handshake is in the clear, so even without content you can read **the destination name (SNI), how the client is set up, and what the server chose**.
- The real version lives in **supported_versions**. The record and Hello versions are fixed for compatibility.
- The cipher suites and extensions in a Client Hello are **a fingerprint of the program**.
- In certificates, the **SAN, issuer, validity and SHA-256 fingerprint** matter. Group infrastructure by fingerprint; serial numbers are only unique within an issuer.
- **In TLS 1.3 the certificate is encrypted.** Fill the gap with SNI, CT logs and other records.
- ECH hides even the SNI, and DNS HTTPS records become a new lead.

## Review questions { #review }

**Question 1. (Versions)** The Version field in a Server Hello is `0x0303` (TLS 1.2). Can you conclude the connection is TLS 1.2?

??? success "Answer and explanation"
    **No.** For compatibility, TLS 1.3 freezes the Version field at `0x0303` and puts the real version in the **supported_versions extension**. If the Server Hello has supported_versions set to `0x0304`, it's TLS 1.3. Only take the Version field at face value when that extension is absent.

**Question 2. (Time)** The "GMT Unix Time" in a Client Hello points to three days before the incident. Is that evidence that the client's clock was three days slow?

??? success "Answer and explanation"
    **No.** The major TLS libraries fill the first four bytes of the Random randomly too; Wireshark just decodes them as a date. In this lab it came out as 2057. Judge connection times by the capture device's timestamps, and check the client's clock against other evidence such as the HTTP Date header (when in cleartext) or endpoint logs.

**Question 3. (TLS 1.3 certificates)** Zeek's `x509.log` has no certificates at all for a suspicious IP. Did the server not use a certificate?

??? success "Answer and explanation"
    **It was most likely a TLS 1.3 connection.** In TLS 1.3 the Certificate message is encrypted, so the sensor can't see it (or session resumption meant there was no certificate exchange at all). Check the version and SNI in `ssl.log`, search CT logs for the SNI, or, keeping OPSEC in mind, fetch the server's certificate from a separate environment.

**Question 4. (Grouping infrastructure)** Two IPs present certificates with the serial number `1000`. Can you report them as the same certificate?

??? success "Answer and explanation"
    **Not yet.** Serial numbers are only unique **within one issuer**. Anyone can put any number on a self-signed certificate, and tools with the same default can produce the same number. Only a matching **SHA-256 fingerprint** of the whole certificate shows it's the same certificate (the same public key). In this lab the fingerprints matched as well, so we could group the servers as one piece of infrastructure.

**Question 5. (No SNI)** Someone suggests alerting on every Client Hello without SNI. How would you respond?

??? success "Answer and explanation"
    **It'll throw up a lot of false positives.** RFC 6066 doesn't allow IP addresses in SNI, so legitimate clients that connect by IP (management consoles, appliance APIs, the curl in this lab) send no SNI. A missing SNI is useful **in combination with other conditions**: connecting without SNI to an external server with a named public certificate, a short or outdated suite list, a regular interval, or a known fingerprint (Lesson 5.3).

**Question 6. (ECH)** Staff PCs are only sending the same CDN name as their SNI. What could be going on, and what else can you look at?

??? success "Answer and explanation"
    They may be using **ECH**. The outer Client Hello only has the CDN's public name, and the real SNI is encrypted inside the `encrypted_client_hello` extension. Look at **DNS lookups just before the connection (especially the names in HTTPS record queries)**, browser history on the endpoints, and TLS inspection records from the proxy. If company policy doesn't allow it, ECH can be switched off by browser policy.

## References { #references }

- Tools used in this environment: Go 1.24.7, OpenSSL 3.0.13, curl 8.5.0, Python 3.13, tcpdump, tshark 4.2.2. Output was produced on the morning of 14 December 2026 (KST).
- E. Rescorla, [RFC 8446 — The Transport Layer Security (TLS) Protocol Version 1.3](https://www.rfc-editor.org/rfc/rfc8446) (4.1.2 Client Hello and legacy_version, 4.2.1 supported_versions, Appendix D.4 compatibility mode). Checked: 14 December 2026.
- D. Eastlake 3rd, [RFC 6066 — TLS Extensions: Extension Definitions](https://www.rfc-editor.org/rfc/rfc6066) (section 3, Server Name Indication, no IP addresses). Checked: 14 December 2026.
- [RFC 9849 — TLS Encrypted Client Hello](https://www.rfc-editor.org/rfc/rfc9849.html) (March 2026). Checked: 14 December 2026.
- D. Benjamin, [RFC 8701 — Applying GREASE to TLS Extensibility](https://www.rfc-editor.org/rfc/rfc8701). Checked: 14 December 2026.
- CA/Browser Forum, [Ballot SC-081v3: Introduce Schedule of Reducing Validity and Data Reuse Periods](https://cabforum.org/2025/04/11/ballot-sc081v3-introduce-schedule-of-reducing-validity-and-data-reuse-periods/). Checked: 14 December 2026.
- Let's Encrypt, [Certificate Lifetime Rationale and Plans](https://letsencrypt.org/docs/cert-lifetimes/) (90-day default, optional 6-day, 45 days by February 2028). Checked: 14 December 2026.
- In this series: [Lesson 5.1](encoding-and-encryption.md) (symmetric and asymmetric ciphers, DH, forward secrecy), [Lesson 1.11](../part-1/network-evidence-acquisition.md) (where to capture), [Lesson 1.13](../part-1/lab-carving-exfiltrated-data.md) (Export Packet Bytes).

!!! note "About this page"
    These are personal study notes, rewritten from a range of learning materials. The lab capture was built with the scripts on this page, and the results were produced by running them in this environment. The case, names, addresses and certificates are hypothetical.
