---
title: "5.4 — Decrypting TLS: server private keys, key log files, and reading HTTP/2 with Wireshark and tshark"
tags:
  - training
  - network-forensics
  - tls
  - decryption
---

# 5.4 — Decrypting TLS: server private keys, key log files, and reading HTTP/2 with Wireshark and tshark { #tls-decryption }

!!! abstract "What this lesson covers"
    - The **two ways** TLS can be decrypted: the server's private key (only with RSA key transport) and a **key log file** holding the session keys
    - Decrypting with a server private key: the conditions, Wireshark's RSA Keys setting, the tshark option, and checking the key matches the certificate
    - Key log files (SSLKEYLOGFILE): the format (**[Changed]** RFC 9850, July 2026), how to produce one (browsers, curl, Python, Node.js, Go), and matching lines to connections by Client Random
    - After decryption: HTTP/2 fields (`:authority`, `:path`), exporting files, form data
    - Storing keys inside a pcapng with `editcap --inject-secrets`
    - **[Caution]** A key log file is **evidence just as sensitive as the content itself**
    - Lab: decrypt a TLS 1.3 / HTTP/2 capture with a key log and pull out the request list, a login form and a downloaded file / decrypt Lesson 5.2's suspicious connections with a seized server private key / see why the same key can't open connections with forward secrecy (hands-on)

!!! note "Lab environment and conventions"
    In the same loopback setup as Lessons 5.2 and 5.3, I connected to two Go 1.24 servers with curl 8.5.0, Go 1.24 and Node.js 22, with each client writing its session keys to a key log file. Decryption and analysis used tshark and editcap 4.2.2. **(Lab output)** was produced on the morning of 14 December 2026 (KST). The case is **(hypothetical)**; names, addresses, accounts and passwords are all made up.

## 1. The situation: two keys turn up { #situation }

**(Hypothetical)** As the investigation goes on, two things that can unlock TLS turn up.

1. At law enforcement's request, the hosting provider for the suspicious server `192.0.2.77` seized the server, and we've been handed its **TLS private key**, `c2.key`. Can it decrypt the capture from Lesson 5.2?
2. To check what the in-house portal app actually sends and receives, the security team set up an **analysis PC** where the browser and tools write their session keys to a file, then reproduced the same work while capturing.

This lesson covers how both methods work and what they need, and the lab decrypts both for real.

## 2. What you need to decrypt { #conditions }

Decrypting TLS-protected data ultimately comes down to **that connection's session keys**. There are only two ways to get them.

| Method | What you need | Connections it opens | Connections it can't open |
| --- | --- | --- | --- |
| **Server private key** | The server's RSA private key, and a capture with **the whole handshake** | TLS 1.2 and earlier connections using **RSA key transport** (`TLS_RSA_WITH_...`) | Every (EC)DHE connection, **all of TLS 1.3** |
| **Key log file** | Session secrets recorded by one end at connection time, and a capture of that connection | Any recorded connection, whatever the version or key exchange | Connections that weren't recorded |

Both methods need **the handshake in the capture**. If the capture started after a connection was already under way, even with the key there's no information (such as the Client Random) to match the key to the connection, so it's hard to decrypt. That's why continuous collection matters (Lesson 1.11).

## 3. Decrypting with the server's private key { #rsa-key }

### 3.1 How it works and what it needs { #rsa-how }

With RSA key transport, the client **encrypts the session key material (the pre-master secret) with the server's public key** and sends it in the Client Key Exchange message (Lesson 5.1 section 7.1, Lesson 5.2 section 3.1). With the server's private key you can unwrap it and rebuild the session keys.

The conditions are:

- The connection must be **TLS 1.2 or earlier**, and the suite the server chose must be **`TLS_RSA_WITH_...`** (RSA key exchange). The RSA in `TLS_ECDHE_RSA_...` is only for signing, so that won't work.
- The capture must include **everything from the Client Hello to the Client Key Exchange**.
- The private key must be **the pair of that server's certificate**. Check by comparing the public key in the certificate with the public key derived from the private key (section 8.8).
- If the key file is password-protected, you need the password too.
- For a shortened handshake using session resumption (session ID or ticket), **the original full handshake** must also be in the same capture.

Most internet servers now use ECDHE or TLS 1.3, so this method doesn't often apply. But you'll still meet it in **old internal systems**, appliances that stick with RSA for performance, and, as in this case, **attack tools that pick their own suites**.

### 3.2 Setting it up { #rsa-setup }

- **Wireshark**: add the private key file (PEM or PKCS#12) under Edit → Preferences → **RSA Keys**. Older versions put it under Protocols → TLS → RSA keys list, along with an IP, port and protocol.
- **tshark**: use the `-o 'uat:rsa_keys:"key file path","password"'` option. tshark also reads settings saved in Wireshark.

## 4. Decrypting with a key log file { #keylog }

### 4.1 The format { #keylog-format }

A key log file is a text file with one **"label + Client Random + secret"** per line. It started life as a debugging format in Mozilla's NSS library, but nearly every TLS library supports it now, and in July 2026 it was written up as **RFC 9850** (an Informational document).

```text
CLIENT_RANDOM <64-char Client Random> <96-char master secret>        ← TLS 1.2 and earlier
CLIENT_HANDSHAKE_TRAFFIC_SECRET <Client Random> <secret>              ← TLS 1.3
SERVER_HANDSHAKE_TRAFFIC_SECRET <Client Random> <secret>
CLIENT_TRAFFIC_SECRET_0 <Client Random> <secret>
SERVER_TRAFFIC_SECRET_0 <Client Random> <secret>
EXPORTER_SECRET <Client Random> <secret>                              ← not used for decryption
```

- The second value is the **Random (32 bytes)** from that connection's Client Hello. Wireshark uses it to work out **which line belongs to which connection**.
- TLS 1.2 needs one line (the master secret). TLS 1.3 has separate secrets per direction for the handshake and for data, so it needs four lines. With only the two data lines you'll see the data but not the encrypted parts of the handshake, such as the certificate.
- A connection that used 0-RTT (early data) also gets `CLIENT_EARLY_TRAFFIC_SECRET` and `EARLY_EXPORTER_SECRET` lines. With those two, RFC 9850 defines seven labels for TLS 1.3.

### 4.2 How to produce one { #keylog-make }

| Program | How |
| --- | --- |
| Firefox, Chrome and other major browsers | Set the environment variable `SSLKEYLOGFILE=path` before launching |
| curl (built with OpenSSL and others) | The same environment variable |
| Python `ssl` | `ssl.create_default_context()` reads the environment variable. To set it directly, use `context.keylog_filename` |
| Node.js | `node --tls-keylog=path` |
| Go | Doesn't read the environment variable. You have to set `tls.Config.KeyLogWriter` in code |
| C programs using OpenSSL | `SSL_CTX_set_keylog_callback()` |

It's fine for several programs to append to the same file; Wireshark picks the right lines by Client Random.

### 4.3 Setting it up { #keylog-setup }

- **Wireshark**: point Edit → Preferences → Protocols → **TLS** → **(Pre)-Master-Secret log filename** at the file.
- **tshark**: `-o tls.keylog_file:path`.
- **Putting the keys inside a pcapng**: `editcap --inject-secrets tls,keyfile input.pcap output.pcapng`. The keys go into the pcapng's **Decryption Secrets Block (DSB)**, so whoever receives it sees the decrypted view without any setup. It makes evidence handling simpler, but that file then becomes **as sensitive as plaintext**.

### 4.4 [Caution] Handling key log files { #keylog-caution }

- **A key log file = the content.** Anyone holding this file and the capture can read everything. A TLS 1.2 master secret can even be used to **forge** messages. Treat it exactly like the capture: **hash it and control access**.
- **Don't switch it on in production.** RFC 9850 itself says it **MUST NOT** be used in production systems. Leave `SSLKEYLOGFILE` on a user's PC and any malware that can read the file can read all of their HTTPS.
- Conversely, **an `SSLKEYLOGFILE` someone has quietly switched on** is a trace worth investigating. An attacker may have set it up to steal HTTPS content.
- **Reproducing activity on an analysis PC**, as in this case, is a good use. Once you know what an app really sends, you have a basis for interpreting the size and timing patterns of encrypted production traffic (Lesson 5.3).

## 5. Reading it once it's decrypted { #after }

Once traffic is decrypted, Wireshark and tshark dissect the inner protocol as usual. Display filters, Follow Stream and Export Objects all work as normal.

**HTTP/2** field names differ from HTTP/1.x.

| Meaning | HTTP/1.x | HTTP/2 |
| --- | --- | --- |
| Method | `http.request.method` | `http2.headers.method` |
| Host | `http.host` (Host header) | `http2.headers.authority` (`:authority`) |
| Path | `http.request.uri` | `http2.headers.path` |
| Status code | `http.response.code` | `http2.headers.status` |
| User-Agent | `http.user_agent` | `http2.headers.user_agent` |

In HTTP/2 there's **`:authority`** instead of a `Host` header. Headers with a leading colon (`:method`, `:path` and so on) are called **pseudo-headers**. The profiling you did with HTTP/1.x in Part 2 (counting by host and by path) works just the same with these fields.

## 6. Other ways in { #other-ways }

- **TLS-intercepting proxy**: if the company proxy terminates TLS and re-establishes it, the plaintext is visible at the proxy (Lesson 5.7).
- **Server or load balancer side**: where TLS terminates at a load balancer, the segment behind it is either plaintext or encrypted with separate keys. Some products offer key logging for diagnostics.
- **Endpoint**: there are tools that find session keys in memory, or hook a TLS library's read and write functions to record plaintext before encryption and after decryption. That's endpoint forensics territory, though, and evidence handling procedures must be followed.

## 7. Lab data { #lab-data }

??? example "cli54.go — a Go client that writes a key log"
    ```go
    // cli54: Go client that writes TLS secrets to $SSLKEYLOGFILE (Go doesn't read that variable itself).
    // Usage: SRC=<ip> SSLKEYLOGFILE=<file> cli54 <url> <trust.pem>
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
    	cfg := &tls.Config{RootCAs: pool}
    	if f := os.Getenv("SSLKEYLOGFILE"); f != "" {
    		w, err := os.OpenFile(f, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
    		if err != nil {
    			panic(err)
    		}
    		cfg.KeyLogWriter = w
    	}
    	d := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(os.Getenv("SRC"))}}
    	c := &http.Client{Transport: &http.Transport{DialContext: d.DialContext, TLSClientConfig: cfg, ForceAttemptHTTP2: true}}
    	r, err := c.Get(os.Args[1])
    	if err != nil {
    		fmt.Println("error:", err)
    		os.Exit(1)
    	}
    	b, _ := io.ReadAll(r.Body)
    	fmt.Println(r.Proto, len(b), "bytes")
    }
    ```

??? example "cap54.sh — capture while recording keys"
    ```sh
    #!/bin/sh
    # Lesson 5.4 capture: HTTPS from one PC while every client writes its TLS secrets to a key log file.
    cd "$(dirname "$0")/.."
    unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY all_proxy ALL_PROXY
    ip link set lo mtu 1500; ethtool -K lo tso off gso off gro off >/dev/null 2>&1
    for a in 10.10.6.41 203.0.113.10 198.51.100.20; do ip addr add $a/32 dev lo 2>/dev/null; done
    P=pki; rm -f keys54.log tls54.pcap
    go/srv53 203.0.113.10:443 $P/portal.pem $P/portal.key 13 & S1=$!
    go/srv53 198.51.100.20:443 $P/shop-chain.pem $P/shop.key 12 & S2=$!
    sleep 1
    tcpdump -q -i lo -s 0 -w tls54.pcap 'tcp port 443' 2>/dev/null & T=$!
    sleep 1
    export SSLKEYLOGFILE=$PWD/keys54.log
    # 1 curl over HTTP/2 (TLS 1.3): a page, then a form login
    curl -s --http2 --interface 10.10.6.41 --cacert $P/trust.pem https://portal.corp.example/home >/dev/null
    curl -s --http2 --interface 10.10.6.41 --cacert $P/trust.pem -d 'user=jkim&pass=Harbour-Lights-77' https://portal.corp.example/login >/dev/null
    sleep 1
    # 2 Go client over HTTP/2: a 200 kB download
    SRC=10.10.6.41 go/cli54 https://portal.corp.example/big $P/trust.pem >/dev/null
    sleep 1
    # 3 curl over HTTP/1.1 to the TLS 1.2 shop (ECDHE)
    curl -s --http1.1 --interface 10.10.6.41 --cacert $P/trust.pem 'https://www.shop.example/basket?item=4471&qty=2' >/dev/null
    sleep 1
    # 4 Node.js with its own key log option
    node --tls-keylog=$PWD/keys54.log scripts/node54.js https://portal.corp.example/api/status $P/trust.pem 10.10.6.41 >/dev/null
    sleep 1
    unset SSLKEYLOGFILE
    # 5 one more connection WITHOUT key logging
    curl -s --http2 --interface 10.10.6.41 --cacert $P/trust.pem https://portal.corp.example/private >/dev/null
    sleep 1
    kill $T; sleep 1; kill $S1 $S2 2>/dev/null; wait 2>/dev/null
    ```

Five of the six connections recorded keys, and the last one (stream 5) deliberately didn't. The Go server is `srv53.go` and the Node.js client is `node53.js`, both from Lesson 5.3.

**(Lab output)**

```text
$ sha256sum tls54.pcap keys54.log | cut -c1-16,65-
ec0f1e21e30b5439  tls54.pcap
12ef6f2748283889  keys54.log
$ capinfos -c tls54.pcap | tail -1
Number of packets:   320
$ cut -d' ' -f1 keys54.log | sort | uniq -c
      4 CLIENT_HANDSHAKE_TRAFFIC_SECRET
      1 CLIENT_RANDOM
      4 CLIENT_TRAFFIC_SECRET_0
      3 EXPORTER_SECRET
      4 SERVER_HANDSHAKE_TRAFFIC_SECRET
      4 SERVER_TRAFFIC_SECRET_0
```

The file holds keys for four TLS 1.3 connections (four handshake and data secret lines plus one `EXPORTER_SECRET` line each; Go doesn't write `EXPORTER_SECRET`, so it has four) and one TLS 1.2 connection (one `CLIENT_RANDOM` line).

## 8. Lab: decrypting { #lab }

### 8.1 Before and after { #lab-before-after }

First, the protocol hierarchy statistics without keys.

**(Lab output)**

```text
$ tshark -r tls54.pcap -q -z io,phs | sed -n '5,12p'

eth                                      frames:320 bytes:245240
  ip                                     frames:320 bytes:245240
    tcp                                  frames:320 bytes:245240
      tls                                frames:115 bytes:65166
        tcp.segments                     frames:26 bytes:22383
          tls                            frames:10 bytes:12664
===================================================================
```

Nothing but TLS on top of TCP. Now point it at the key log file.

**(Lab output)**

```text
$ tshark -r tls54.pcap -o tls.keylog_file:keys54.log -q -z io,phs | sed -n '5,30p'

eth                                      frames:320 bytes:245240
  ip                                     frames:320 bytes:245240
    tcp                                  frames:320 bytes:245240
      tls                                frames:115 bytes:65166
        http2                            frames:43 bytes:12857
          http2                          frames:20 bytes:3585
            http2                        frames:4 bytes:1483
              http2                      frames:1 bytes:161
              tcp.segments               frames:1 bytes:1012
            data-text-lines              frames:2 bytes:415
            urlencoded-form              frames:1 bytes:209
          tls.segments                   frames:12 bytes:7074
            tcp.segments                 frames:5 bytes:6395
              tls                        frames:4 bytes:6056
          tcp.segments                   frames:1 bytes:1049
          data-text-lines                frames:1 bytes:97
        tcp.segments                     frames:19 bytes:13927
          tls                            frames:6 bytes:6608
        http                             frames:4 bytes:953
          data-text-lines                frames:2 bytes:526
===================================================================
```

**`http2`** (43 frames) and **`http`** (4 frames) now appear under TLS, with `urlencoded-form` (a form submission) and `data-text-lines` (bodies) inside. Same file, same packets; one key changes what you can see.

### 8.2 The request list { #lab-requests }

I pulled HTTP/2 and HTTP/1.1 requests in one go.

**(Lab output)**

```text
$ tshark -r tls54.pcap -o tls.keylog_file:keys54.log -Y 'http2.headers.method || http.request' -T fields -e tcp.stream -e http2.headers.method -e http2.headers.authority -e http2.headers.path -e http.request.method -e http.host -e http.request.uri
0	GET	portal.corp.example	/home			
1	POST	portal.corp.example	/login			
2	GET	portal.corp.example	/big			
3				GET	www.shop.example	/basket?item=4471&qty=2
4				GET	portal.corp.example	/api/status
```

Streams 0–2 are HTTP/2 (`:authority`, `:path`), and streams 3 and 4 are HTTP/1.1 (`Host`, URI). Stream 3 is a **TLS 1.2 + ECDHE** connection, but the `CLIENT_RANDOM` line opened it anyway. The key log method works regardless of forward secrecy.

### 8.3 Form data { #lab-form }

**(Lab output)**

```text
$ tshark -r tls54.pcap -o tls.keylog_file:keys54.log -Y urlencoded-form -T fields -e frame.number -e tcp.stream -e urlencoded-form.key -e urlencoded-form.value -E occurrence=a
31	1	user,pass	jkim,Harbour-Lights-77
```

The **username and password** in stream 1's `POST /login` are there in full. That's why section 4.4 said a key log file is "the same as the content". In a real investigation report you'd mask the password (e.g. `Harb***`) and keep the original only in the evidence store.

### 8.4 Exporting files { #lab-export }

Export Objects pulls out HTTP/2 responses too.

**(Lab output)**

```text
$ rm -rf export; mkdir export; tshark -r tls54.pcap -o tls.keylog_file:keys54.log -q --export-objects http,export; ls -l export | awk 'NR>1 {print $5, $9}'
51 basket%3fitem=4471&qty=2
204800 big
52 home
32 login
53 login(1)
58 status
$ sha256sum export/big | cut -c1-16
e3272bc45cd3a2b4
```

The 200 KB `big` (stream 2) came out intact. `login` and `login(1)` are the POST request body (32 bytes) and the response (53 bytes). Hash exported files straight away (Lesson 1.13).

### 8.5 A connection with no key { #lab-missing }

I matched the second field in the key log file (the Client Random) against each connection's Client Hello Random.

**(Lab output)**

```text
$ tshark -r tls54.pcap -Y 'tls.handshake.type==1' -T fields -e tcp.stream -e tls.handshake.random | while read s r; do n=$(grep -c "$r" keys54.log); echo "stream $s  random ${r:0:16}...  lines in key log: $n"; done
stream 0  random 6e978dd6d79ff669...  lines in key log: 5
stream 1  random dffeff3cd3f000fa...  lines in key log: 5
stream 2  random 240ab038b77d1348...  lines in key log: 4
stream 3  random fa0da355724fbfe2...  lines in key log: 1
stream 4  random d6a7a02eeb823506...  lines in key log: 5
stream 5  random 64570aadd551e392...  lines in key log: 0
$ grep -c '64570aadd551e392' keys54.log; tshark -r tls54.pcap -o tls.keylog_file:keys54.log -Y 'tcp.stream==5 && tls.record.opaque_type==23' -T fields -e frame.number -e _ws.col.Info | head -3
0
305	Server Hello, Change Cipher Spec, Application Data, Application Data, Application Data, Application Data, Application Data
307	Change Cipher Spec, Application Data
308	Application Data
```

Streams 0, 1 and 4 have five lines each, stream 2 (the Go client) has four, and stream 3 (TLS 1.2) has one. **Stream 5 has none.** So even with the key log loaded, stream 5 still only shows as `Application Data`. This lets you state precisely in a report which connections had keys and which didn't. Connections without keys are assessed with the methods from Lesson 5.3 (size and timing).

### 8.6 Putting the keys in a pcapng { #lab-dsb }

**(Lab output)**

```text
$ editcap --inject-secrets tls,keys54.log tls54.pcap tls54-dsb.pcapng
$ capinfos tls54-dsb.pcapng | grep -i secret
Number of decryption secrets in file: 1
$ tshark -r tls54-dsb.pcapng -Y 'http2.headers.path' -T fields -e tcp.stream -e http2.headers.path
0	/home
1	/login
2	/big
```

`tls54-dsb.pcapng` carries the keys, so the request paths show up without any `-o` option. Handy for passing to a colleague, but this file now has to be handled **at the same level as plaintext evidence**.

### 8.7 Decrypting with the seized server private key { #lab-rsa }

Now for question 1. First, check which suites the server chose in Lesson 5.2's capture `tls52.pcap`, then decrypt with the seized `c2.key`.

**(Lab output)**

```text
$ tshark -r tls52.pcap -Y 'tls.handshake.type==2' -T fields -e tcp.stream -e ip.src -e tls.handshake.ciphersuite
0	203.0.113.10	0x1301
1	198.51.100.20	0xc02b
2	203.0.113.10	0x1301
3	192.0.2.77	0x0035
4	192.0.2.77	0x0035
5	192.0.2.78	0x0035
6	192.0.2.77	0xc030
$ tshark -r tls52.pcap -o 'uat:rsa_keys:"pki/c2.key",""' -Y http.request -T fields -e tcp.stream -e ip.dst -e http.request.method -e http.request.uri
3	192.0.2.77	GET	/cfg?id=FIN-WS07&seq=0
4	192.0.2.77	GET	/cfg?id=FIN-WS07&seq=1
5	192.0.2.78	GET	/cfg?id=FIN-WS07&seq=0
```

Streams 3, 4 and 5 (`192.0.2.77/78`) use `0x0035` = **`TLS_RSA_WITH_AES_256_CBC_SHA`**, i.e. RSA key transport. With the private key loaded, the requests on all three connections are visible: the `/cfg?id=FIN-WS07&seq=...` we could only guess at in Lesson 5.2, a **configuration request carrying the PC's name**. The connection to `192.0.2.78` decrypted with the same key as well, confirming Lesson 5.2's conclusion that the two servers **share a certificate and key**.

Following one of the streams looks like this.

**(Lab output)**

```text
$ tshark -r tls52.pcap -o 'uat:rsa_keys:"pki/c2.key",""' -q -z follow,tls,ascii,3 | sed -n '6,18p'
Node 1: 192.0.2.77:8443
101
GET /cfg?id=FIN-WS07&seq=0 HTTP/1.1
Host: 192.0.2.77
User-Agent: Mozilla/5.0
Connection: close


	4268
HTTP/1.0 200 ok
Content-type: text/html

<HTML><BODY BGCOLOR="#ffffff">
```

The response is the status page of OpenSSL's test server (`s_server -www`), because that's what the lab used. In a real case, this is where you'd expect to find commands or configuration values.

### 8.8 A connection the same key can't open { #lab-pfs }

The same server (with the same certificate and key) was used in Lesson 5.3's capture too. Let's try the same key on it.

**(Lab output)**

```text
$ tshark -r ../53/tls53.pcap -Y 'tls.handshake.type==2 && ip.src==192.0.2.77' -T fields -e tls.handshake.ciphersuite | sort | uniq -c
     11 0xc013
$ tshark -r ../53/tls53.pcap -o 'uat:rsa_keys:"pki/c2.key",""' -Y 'http.request && ip.dst==192.0.2.77' | wc -l
0
$ openssl rsa -in pki/c2.key -pubout 2>/dev/null | sha256sum | cut -c1-16; openssl x509 -in pki/c2.pem -pubkey -noout | sha256sum | cut -c1-16
28ebc1701128e941
28ebc1701128e941
```

In Lesson 5.3 the server chose **`0xc013` (ECDHE-RSA-AES128-SHA)** all 11 times. Key exchange was ECDHE, so with the same private key loaded, **zero** HTTP requests decrypt. The server's private key was only used for signing (Lesson 5.1 section 7.2). The last two lines confirm that the public key derived from the private key hashes the same as the certificate's public key. **It wasn't the wrong key; forward secrecy is why it didn't decrypt.** Reports should make that distinction clear.

## 9. Interpreting it in a real investigation { #in-practice }

- **Check the suites first.** When you're handed a server private key, look at the suite in the Server Hello. Knowing from the start that only `TLS_RSA_WITH_...` connections will open saves wasted effort.
- **Check the key matches the certificate.** Compare public key hashes to tell "the key's right, but forward secrecy stops us" apart from "the key's wrong".
- **Keep the key log file bundled with the capture.** Record its hash, how it was collected (which PC, who switched it on, when) and the matching capture files. If you've injected it into a pcapng, that file is sensitive evidence in its own right.
- **Report both what decrypted and what didn't.** Use the Client Random comparison to state which connections opened and which didn't. The existence of connections you couldn't open is an important fact too.
- **Reproduction captures are a key to interpretation.** Once you've decrypted an app's requests on an analysis PC and know their shape (size, order), you can find the same shape in encrypted production traffic.

## 10. Updates as of 2026 { #updates-2026 }

- **[Changed] The key log format is documented.** RFC 9850, "The SSLKEYLOGFILE Format for TLS" (July 2026, Informational), sets out the labels (seven for TLS 1.3, plus `ECH_SECRET` and `ECH_CONFIG` for ECH) and the media type `application/sslkeylogfile`. It also explicitly rules out production use.
- **[Changed] The server private key method is increasingly rare.** With TLS 1.3 and ECDHE as the default, connections that a server private key can open survive only in old systems and home-made tools.
- **[Supplement] ECH and decryption.** For a connection using ECH, the key log needs an `ECH_SECRET` line before you can see the inner Client Hello (the real SNI).
- **[Supplement] QUIC (HTTP/3)** can be decrypted with a key log file too. The format is the same, so the same file works.

## 11. Summary { #summary }

- There are two ways to get session keys: **the server's private key** (only TLS 1.2-and-earlier RSA key transport) and **a key log file** (any recorded connection).
- Both need **a capture that includes the handshake**.
- Key log files are matched to connections by Client Random. Comparing them tells you exactly which connections decrypted.
- Once decrypted, HTTP/2 is analysed through the `http2.headers.*` fields just like HTTP/1.x, and files can be exported.
- Handle key log files, and pcapngs with keys inside, **as sensitively as plaintext**. Don't switch key logging on in production.

## Review questions { #review }

**Question 1. (Server private key)** A web server admin hands you the private key, but loading it into Wireshark doesn't decrypt a single connection. Give three possible reasons.

??? success "Answer and explanation"
    (1) The connections use **ECDHE or TLS 1.3**, so forward secrecy means they were never going to open (the most common reason). (2) The key **isn't the pair of that server's certificate** (a different server, or a key from before or after renewal). Check by comparing public key hashes. (3) The capture **has no handshake** (it started mid-connection, or it only has resumed sessions without the original handshake). Other possibilities include a key file password or a non-standard port.

**Question 2. (Key log labels)** A key log file only has `CLIENT_TRAFFIC_SECRET_0` and `SERVER_TRAFFIC_SECRET_0`, with no HANDSHAKE lines. What can and can't you see?

??? success "Answer and explanation"
    You can see a TLS 1.3 connection's **application data** (HTTP requests and responses). But without the secrets for the handshake phase, you can't see **the encrypted handshake messages** (Encrypted Extensions, the server certificate and so on). If you need the server certificate, configure logging to include the HANDSHAKE lines as well.

**Question 3. (Matching connections)** You have a key log file, but some connections decrypt and others don't. How do you check?

??? success "Answer and explanation"
    Pull the **Random** from each connection's Client Hello and look for it in the second column of the key log file. If it isn't there, that connection's keys weren't recorded (connections before key logging was switched on or after it was turned off, connections from other programs that don't support key logging, and so on). Stream 5 in this lab is an example.

**Question 4. (HTTP/2 fields)** You tried counting decrypted HTTP/2 traffic by host with an `http.host` filter, and got nothing. Why?

??? success "Answer and explanation"
    HTTP/2 has an **`:authority` pseudo-header** instead of a Host header, and the Wireshark field is **`http2.headers.authority`**. Use `http2.headers.path` for the path and `http2.headers.method` for the method. If the capture mixes HTTP/1.x and HTTP/2, pull both sets of fields.

**Question 5. (Evidence handling)** A colleague has put a pcapng with keys injected onto a shared drive "so it's easy to look at". What's the problem?

??? success "Answer and explanation"
    That file is **equivalent to the decrypted plaintext**. Passwords, personal information and business content may all be visible. Access needs to be controlled at least as tightly as the original capture, with its hash and handling recorded. If sharing is necessary, make a derived copy cut down to the relevant parts with sensitive information masked, and keep the original in the evidence store.

**Question 6. (Production)** Someone suggests switching on `SSLKEYLOGFILE` on every staff PC to help future investigations. How would you respond?

??? success "Answer and explanation"
    **Push back.** Anyone (malware included) who can read that file could read all HTTPS, and RFC 9850 rules out production use. The privacy and legal issues are serious too. If the organisation needs content, use a controlled approach such as a **TLS inspection proxy** that has been through legal review (Lesson 5.7), and when analysis is needed, **reproduce the activity on an analysis PC**.

## References { #references }

- Tools used in this environment: Go 1.24.7, curl 8.5.0, Node.js 22.23, tshark and editcap 4.2.2, OpenSSL 3.0.13. Output was produced on the morning of 14 December 2026 (KST).
- M. Thomson et al., [RFC 9850 — The SSLKEYLOGFILE Format for TLS](https://www.rfc-editor.org/rfc/rfc9850) (July 2026, Informational: the list of labels, no production use). Checked: 14 December 2026.
- Wireshark Wiki, [TLS](https://wiki.wireshark.org/TLS) (RSA key and key log file settings, conditions). Checked: 14 December 2026.
- Wireshark Documentation, [editcap](https://www.wireshark.org/docs/man-pages/editcap.html) (`--inject-secrets`). Checked: 14 December 2026.
- Node.js Documentation, [Command-line options: --tls-keylog](https://nodejs.org/api/cli.html). Checked: 14 December 2026.
- Go Documentation, [crypto/tls: Config.KeyLogWriter](https://pkg.go.dev/crypto/tls#Config). Checked: 14 December 2026.
- In this series: [Lesson 5.1](encoding-and-encryption.md) (forward secrecy), [Lesson 5.2](tls-handshake.md) (the handshake and the suspicious server), [Lesson 5.3](tls-profiling.md) (size and timing), [Lesson 1.13](../part-1/lab-carving-exfiltrated-data.md) (hashing exported files).

!!! note "About this page"
    These are personal study notes, rewritten from a range of learning materials. The lab capture was built with the scripts on this page, and the results were produced by running them in this environment. The case, names, addresses and accounts are hypothetical.
