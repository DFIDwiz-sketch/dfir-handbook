---
title: "5.10 — Investigator OPSEC: investigation traces the attacker can see, and blocking too early"
tags:
  - training
  - network-forensics
  - opsec
  - incident-response
---

# 5.10 — Investigator OPSEC: investigation traces the attacker can see, and blocking too early { #investigator-opsec }

!!! abstract "What this lesson covers"
    - How network investigations differ from disk and memory work: collection happens in a **live environment**, and the investigation itself can **tip off the attacker**
    - Lab: seeing for yourself **how our investigative actions show up** on DNS and web servers the attacker runs (run for real)
    - OSINT and tracking technology, compromised internal communications, and the traffic investigators' own kit generates
    - How attackers respond to **blocking too early**
    - Ways to reduce the risk: third-party services, a separate connection, a research browser, and "never do internet research from the forensic workstation"
    - The value of the intelligence we produce, and protecting it: the Pyramid of Pain

!!! note "Lab environment and conventions"
    The attacker's authoritative DNS server and web server, a web cache service, the company DNS resolver, a mobile carrier's resolver and two investigator machines were all set up as **network namespaces** on one computer. Every address and name comes from documentation ranges, and the attacker's servers are small Python programs written for the lab. The browser was Chromium 158 (Playwright headless), DNS lookups used dig, capture used tcpdump, and analysis used tshark 4.2.2. The **(Lab output)** blocks were produced on the afternoon of 14 December 2026 (KST). The **(Illustrative output)** block was constructed to explain a point and is not the result of running anything. The case is **(hypothetical)**.

## 1. The situation: what you want to do the moment the alert fires { #situation }

**(Hypothetical)** An alert says a user PC is talking to `www.update-cdn.example` (203.0.113.80). Team members immediately want to:

- `nslookup` the domain from an office PC and open the site in a browser.
- Look up an odd subdomain that only seems to have been used last Tuesday (`x7kq2a.update-cdn.example`).
- Email the company-wide admins group: "Found the C2 server, blocking the IP now."
- Block 203.0.113.80 at the firewall straight away.

These are all natural things to do, but as this lesson shows, **each one can tip off the attacker**.

## 2. What makes network investigations different { #why-different }

Disk and memory forensics have a well-established approach: take a **snapshot** at a point in time, then analyse it repeatedly offline. Network investigations differ in two ways.

1. **The investigation itself makes things happen.** A single DNS lookup or a perimeter firewall block can tell the attacker they've been spotted. If the attacker has taken over a proxy server, they can watch all our web research. Simply opening a URL linked to the malware could bring in yet more malicious files.
2. **Collection happens live.** Switches, routers and firewalls can't be taken offline for long, and their firmware often has nothing like disk snapshots or restore points. People have to work directly on devices that are in service.

So **operational security (OPSEC)** has to be looked after from the moment of collection, both to keep the results intact and to keep the attacker from noticing. Without it, an investigation can stop dead.

## 3. Ideal versus reality { #ideal-vs-reality }

Ideally, sensors would connect to the network only through **one-way, read-only taps**, and analysis would happen in **a space completely cut off from the internet**. The attacker would then have almost no way to learn about the investigation.

Reality is different:

- You **can't keep an up-to-date offline copy** of the whole of DNS or WHOIS.
- **Scoping** is iterative and dynamic by nature, so it needs ongoing access to both the environment and the internet. To work out whether some HTTP traffic is an ad company's tracking cookie or an attacker's phishing, you eventually have to look outside.

So the answer isn't "never connect". Instead, sort out **what genuinely needs to be online, what's merely more convenient online, and what works just as well offline**, and reduce the risk for the things that do need to be online.

## 4. Lab: what ends up on the attacker's servers { #lab }

### 4.1 Lab setup { #lab-setup }

| Role | Address | Description |
| --- | --- | --- |
| Attacker DNS and web | 203.0.113.53, 203.0.113.80 | Authoritative DNS for the `update-cdn.example` zone and a web server. Logs every query and request received |
| Company DNS resolver | 198.51.100.53 | Resolver used by company PCs and the SIEM (public egress address) |
| SIEM enrichment server | 198.51.100.70 | Automatically does reverse lookups on IPs that appear in alerts |
| Investigator PC (in the office) | 198.51.100.200 | A normal work PC going out via the company egress address; Korean locale, Seoul time |
| Investigator laptop (LTE) | 198.18.7.20 | Mobile hotspot, research browser (English, UTC), carrier resolver 198.18.0.53 |
| Web cache service | 192.0.2.10 | Shows a stored copy of the attacker's page |

The attacker's web page has one image and a short script that reports the visitor's browser **time zone, languages, screen size and platform**. It's a common tracking technique.

??? example "up510.sh — building the lab network from namespaces"
    ```sh
    #!/bin/bash
    # Lab network for lesson 5.10: one bridge, five namespaces, on-link default routes.
    set -e
    ip link del br510 2>/dev/null || true
    for n in atk cache corp siem inv hot carrier; do ip netns del $n 2>/dev/null || true; done
    ip link add br510 type bridge && ip link set br510 up
    iptables -I DOCKER-USER -i br510 -o br510 -j ACCEPT 2>/dev/null || true
    iptables -I FORWARD -i br510 -o br510 -j ACCEPT
    i=0
    add() { # ns addr...
      local n=$1; shift; i=$((i+1))
      ip netns add $n; ip link add v$i type veth peer name e$i; ip link set v$i master br510 up
      ip link set e$i netns $n; ip -n $n link set lo up; ip -n $n link set e$i up
      for a in "$@"; do ip -n $n addr add $a/32 dev e$i; done
      ip -n $n route add default dev e$i src $1
      mkdir -p /etc/netns/$n
    }
    add atk 203.0.113.53 203.0.113.80        # attacker: authoritative DNS + web server
    add cache 192.0.2.10                     # web cache / archive service
    add corp 198.51.100.53                   # company resolver (public egress)
    add siem 198.51.100.70                   # company SIEM enrichment host
    add inv 198.51.100.200                   # investigator PC inside the company (NAT egress)
    add hot 198.18.7.20                      # investigator laptop on an LTE hotspot
    add carrier 198.18.0.53                  # mobile carrier resolver
    echo "nameserver 198.51.100.53" > /etc/netns/inv/resolv.conf
    echo "nameserver 198.51.100.53" > /etc/netns/siem/resolv.conf
    echo "nameserver 198.18.0.53"   > /etc/netns/hot/resolv.conf
    printf '127.0.0.1 localhost\n192.0.2.10 webcache.example\n' > /etc/netns/hot/hosts
    printf '127.0.0.1 localhost\n' > /etc/netns/inv/hosts
    ```

??? example "atkdns510.py, atkweb510.py — the attacker's logging servers"
    ```python
    """'Attacker-controlled' authoritative DNS server for the lab zone update-cdn.example.
    Answers A queries for any name in the zone and PTR for 203.0.113.80, and logs every query
    (time, source IP, query name, type) the way an attacker would see them."""
    import socket, struct, sys, datetime
    LOG = open(sys.argv[2], 'a', buffering=1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((sys.argv[1], 53))
    def name(b, o):
        parts = []
        while b[o]: parts.append(b[o + 1:o + 1 + b[o]].decode()); o += 1 + b[o]
        return '.'.join(parts), o + 1
    while True:
        q, (ip, port) = s.recvfrom(512)
        qid, = struct.unpack('!H', q[:2]); qn, o = name(q, 12); qt, = struct.unpack('!H', q[o:o + 2])
        ts = datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=9))).strftime('%H:%M:%S')
        LOG.write(f'{ts} query from {ip}:{port} {qn} {dict([(1, "A"), (12, "PTR"), (28, "AAAA")]).get(qt, qt)}\n')
        ans = b''
        if qt == 1 and qn.endswith('update-cdn.example'):
            ans = b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 300, 4) + bytes([203, 0, 113, 80])
        elif qt == 12 and qn == '80.113.0.203.in-addr.arpa':
            ptr = b'\x03www\x0aupdate-cdn\x07example\x00'
            ans = b'\xc0\x0c' + struct.pack('!HHIH', 12, 1, 300, len(ptr)) + ptr
        rc = 0 if ans or qn.endswith(('update-cdn.example', 'in-addr.arpa')) else 5
        hdr = struct.pack('!HHHHHH', qid, 0x8400 | rc, 1, 1 if ans else 0, 0, 0)
        s.sendto(hdr + q[12:o + 4] + ans, (ip, port))
    ```

    ```python
    """'Attacker-controlled' web server: logs what each visitor reveals (IP, User-Agent, Referer,
    Accept-Language, and what the page's JavaScript reports back)."""
    import http.server, sys, datetime, urllib.parse
    LOG = open(sys.argv[2], 'a', buffering=1)
    PAGE = b'''<!DOCTYPE html><html><head><title>Update CDN</title></head><body>
    <h1>Service status</h1><img src="/logo.png" alt="logo">
    <script>
    new Image().src = '/c?tz=' + encodeURIComponent(Intl.DateTimeFormat().resolvedOptions().timeZone)
      + '&lang=' + encodeURIComponent(navigator.languages.join(','))
      + '&scr=' + screen.width + 'x' + screen.height + '&plat=' + encodeURIComponent(navigator.platform);
    </script></body></html>'''
    PNG = bytes.fromhex('89504e470d0a1a0a0000000d4948445200000001000000010806000000'
                        '1f15c4890000000d49444154789c6360000000000500010d0a2db40000000049454e44ae426082')
    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_GET(self):
            ts = datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=9))).strftime('%H:%M:%S')
            LOG.write(f'{ts} {self.client_address[0]} GET {urllib.parse.unquote(self.path)} | UA={self.headers.get("User-Agent")} '
                      f'| Referer={self.headers.get("Referer", "-")} | Lang={self.headers.get("Accept-Language", "-")}\n')
            body, ct = (PNG, 'image/png') if self.path == '/logo.png' else (PAGE, 'text/html') if self.path == '/' else (b'', 'text/plain')
            self.send_response(200); self.send_header('Content-Type', ct); self.send_header('Content-Length', str(len(body)))
            self.end_headers(); self.wfile.write(body)
    class S(http.server.ThreadingHTTPServer):
        def server_bind(self):  # skip the reverse DNS lookup http.server does at start-up
            import socketserver; socketserver.TCPServer.server_bind(self)
            self.server_name, self.server_port = self.server_address[:2]
    S((sys.argv[1], 80), H).serve_forever()
    ```

??? example "fwd510.py, cache510.py, browse510.js — resolver, cache service, browser"
    ```python
    """Minimal recursive-resolver stand-in: forwards every query to the zone's authoritative
    server from its own address and relays the answer (so the attacker sees the resolver's IP)."""
    import socket, sys
    lis = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); lis.bind((sys.argv[1], 53))
    up = (sys.argv[2], 53)
    while True:
        q, cli = lis.recvfrom(512)
        o = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); o.bind((sys.argv[1], 0)); o.settimeout(2)
        try:
            o.sendto(q, up); a, _ = o.recvfrom(512); lis.sendto(a, cli)
        except OSError: pass
        o.close()
    ```

    ```python
    """A 'web cache / archive' service that serves a stored copy of the attacker page.
    Scripts are stripped, but the image still points at the original server."""
    import http.server, sys
    COPY = b'''<!DOCTYPE html><html><head><title>Cached: Update CDN</title></head><body>
    <p>This is a cached copy of http://www.update-cdn.example/ taken 2026-12-01.</p>
    <h1>Service status</h1><img src="http://www.update-cdn.example/logo.png" alt="logo">
    </body></html>'''
    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_GET(self):
            self.send_response(200); self.send_header('Content-Type', 'text/html'); self.send_header('Content-Length', str(len(COPY)))
            self.end_headers(); self.wfile.write(COPY)
    class S(http.server.ThreadingHTTPServer):
        def server_bind(self):  # skip the reverse DNS lookup http.server does at start-up
            import socketserver; socketserver.TCPServer.server_bind(self)
            self.server_name, self.server_port = self.server_address[:2]
    S((sys.argv[1], 80), H).serve_forever()
    ```

    ```javascript
    // Open a URL in headless Chromium with a given locale and time zone: node browse510.js URL LOCALE TZ
    const { chromium } = require('playwright');
    (async () => {
      const [url, locale, tz] = process.argv.slice(2);
      const b = await chromium.launch();
      const ctx = await b.newContext({ locale, timezoneId: tz });
      const p = await ctx.newPage();
      await p.goto(url, { waitUntil: 'networkidle' });
      await b.close();
    })();
    ```

??? example "lab510.sh — running five investigative actions in turn"
    ```sh
    #!/bin/bash
    # Lesson 5.10 lab: what the attacker's own servers see when we investigate. Run ./up510.sh first.
    cd /tmp/p5/510
    unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY all_proxy ALL_PROXY no_proxy NO_PROXY
    rm -f logs/*.log lab510.pcap
    tcpdump -i br510 -w lab510.pcap -U 'not arp' 2>/dev/null & TD=$!
    ip netns exec atk python3 scripts/atkdns510.py 203.0.113.53 logs/atk-dns.log & P1=$!
    ip netns exec atk python3 scripts/atkweb510.py 203.0.113.80 logs/atk-web.log & P2=$!
    ip netns exec cache python3 scripts/cache510.py 192.0.2.10 & P3=$!
    ip netns exec corp python3 scripts/fwd510.py 198.51.100.53 203.0.113.53 & P4=$!
    ip netns exec carrier python3 scripts/fwd510.py 198.18.0.53 203.0.113.53 & P5=$!
    sleep 2
    # 1. SIEM enrichment: automatic reverse lookup of an IP seen in an alert
    ip netns exec siem dig +short -x 203.0.113.80 @198.51.100.53
    sleep 3
    # 2. Investigator at a company PC checks a DGA-style name that was only used last Tuesday
    ip netns exec inv dig +short x7kq2a.update-cdn.example @198.51.100.53
    sleep 3
    # 3. Investigator opens the C2 site in the normal company browser (Korean locale, Seoul time)
    ip netns exec inv node scripts/browse510.js http://www.update-cdn.example/ ko-KR Asia/Seoul
    sleep 3
    # 4. Investigator on an LTE hotspot, research browser set to en-US and UTC
    ip netns exec hot node scripts/browse510.js http://www.update-cdn.example/ en-US UTC
    sleep 3
    # 5. Same hotspot, but looking at a cached copy instead of the live site
    ip netns exec hot node scripts/browse510.js http://webcache.example/cache?u=www.update-cdn.example en-US UTC
    sleep 2
    kill $P1 $P2 $P3 $P4 $P5; sleep 1; kill $TD; wait 2>/dev/null
    ```

### 4.2 What DNS lookups leave behind { #lab-dns }

This is the log from the attacker's authoritative DNS server.

**(Lab output)**

```text
$ cat logs/atk-dns.log
15:03:44 query from 198.51.100.53:40248 80.113.0.203.in-addr.arpa PTR
15:03:47 query from 198.51.100.53:34098 x7kq2a.update-cdn.example A
15:03:51 query from 198.51.100.53:34989 www.update-cdn.example A
15:03:54 query from 198.18.0.53:55667 www.update-cdn.example A
15:03:58 query from 198.18.0.53:41391 www.update-cdn.example A
```

- **15:03:44, reverse lookup (PTR)**: no person did this; the SIEM **automatically** looked up the IP from the alert. The attacker learns that "someone is looking at 203.0.113.80". Sensor or SIEM settings that reverse-resolve every IP in real time generate a lot of traffic too, and **tell the attacker how mature our defences are**.
- **15:03:47, `x7kq2a.update-cdn.example`**: this name was only used last Tuesday. If the malware uses a **domain generation algorithm (DGA, Lesson 2.7)** that makes names from the date, this query tells the attacker that **that generation of the malware is being analysed**. The attacker can respond, or at least gauge how far ahead of the investigation they are.
- The source of each query is the **resolver** (198.51.100.53, 198.18.0.53), not the investigator's machine. But the company resolver's address means **the company**. The infected PCs use the same resolver, so the attacker can tell that "the victim organisation is looking this name up again right now". Switching to the carrier's resolver hides the organisation, but **the fact that someone is looking** still shows.

### 4.3 What a web visit leaves behind { #lab-web }

This is the attacker's web server log (User-Agents counted separately).

**(Lab output)**

```text
$ sed -E 's/ [|] UA=[^|]*//' logs/atk-web.log
15:03:51 198.51.100.200 GET /| Referer=- | Lang=ko-KR
15:03:51 198.51.100.200 GET /logo.png| Referer=http://www.update-cdn.example/ | Lang=ko-KR
15:03:51 198.51.100.200 GET /c?tz=Asia/Seoul&lang=ko-KR&scr=1280x720&plat=Linux x86_64| Referer=http://www.update-cdn.example/ | Lang=ko-KR
15:03:54 198.18.7.20 GET /| Referer=- | Lang=en-US
15:03:54 198.18.7.20 GET /logo.png| Referer=http://www.update-cdn.example/ | Lang=en-US
15:03:54 198.18.7.20 GET /c?tz=UTC&lang=en-US&scr=1280x720&plat=Linux x86_64| Referer=http://www.update-cdn.example/ | Lang=en-US
15:03:58 198.18.7.20 GET /logo.png| Referer=http://webcache.example/ | Lang=en-US
$ awk -F' [|] ' '{print $2}' logs/atk-web.log | sort | uniq -c
      7 UA=Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/158.0.8127.88 Safari/537.36
```

- **15:03:51, office PC**: the company egress IP, `Accept-Language: ko-KR`, plus the **time zone `Asia/Seoul`**, screen size and platform reported by the script. It's not hard to guess who opened this page from the victim's IP range, in the victim's language and time zone, just after the infection.
- **15:03:54, LTE hotspot + research browser (English, UTC)**: the IP, language and time zone don't link back to the company. That's much better. But if this domain was **set up for one victim alone** (a single-operation domain), the mere existence of a visitor means "that organisation is investigating". Which research methods are acceptable depends on the attacker's skill level.
- The User-Agent was the same headless Chromium all seven times. In practice, consistent traits such as a research browser's User-Agent can also be **a clue that ties several visits together**.

### 4.4 Is a cached or archived copy safe? { #lab-cache }

The last line (15:03:58) is from the investigator opening **a stored copy in the web cache service** rather than the attacker's site. The copy had its scripts removed, but **the image still pointed at the original server**, so the browser fetched `/logo.png` straight from the attacker. Along with the visitor's IP, the attacker learned from `Referer: http://webcache.example/` that **someone is looking at their page through a cache service**. (Because of Chromium's default referrer policy, only the origin was sent to the other site, not the path.)

Caches and internet archives put some distance between you and the source, but before you rely on one, check **what leaks back to the original server**. For example, asking an archive to "save this page now" makes the archive connect to the original server. From the attacker's side, an archive crawler has suddenly turned up.

### 4.5 It shows up in our own logs too { #lab-own-logs }

The same actions look like this on **the company's own sensors**.

**(Lab output)**

```text
$ tshark -r lab510.pcap -t ad -Y 'dns.flags.response == 0 && ip.src == 198.51.100.0/24 && ip.dst == 198.51.100.53' -T fields -e _ws.col.Time -e ip.src -e ip.dst -e dns.qry.name | cut -c12-
15:03:44.693664	198.51.100.70	198.51.100.53	80.113.0.203.in-addr.arpa
15:03:47.720024	198.51.100.200	198.51.100.53	x7kq2a.update-cdn.example
15:03:51.008401	198.51.100.200	198.51.100.53	www.update-cdn.example
```

**(Lab output)**

```text
$ tshark -r lab510.pcap -t ad -Y 'http.request && ip.src == 198.51.100.0/24' -T fields -e _ws.col.Time -e ip.src -e http.host -e http.request.uri -e http.referer | cut -c12-
15:03:51.009655	198.51.100.200	www.update-cdn.example	/	
15:03:51.015955	198.51.100.200	www.update-cdn.example	/logo.png	http://www.update-cdn.example/
15:03:51.027416	198.51.100.200	www.update-cdn.example	/c?tz=Asia%2FSeoul&lang=ko-KR&scr=1280x720&plat=Linux%20x86_64	http://www.update-cdn.example/
```

The investigator PC's DNS queries and web requests have mixed into the company DNS and proxy logs **looking exactly like the infected PCs' records**. A few weeks later, when another analyst looks for "PCs that looked up the C2 name", 198.51.100.200 will turn up too, and could be mistaken for spread of the infection. Record any online actions during the investigation **in the case log, with time, device and address**, so they can be filtered out later.

## 5. OSINT and tracking { #osint }

Open-source intelligence (OSINT) research can also give the attacker **early warning**.

- If the attacker runs the server (web or DNS), they can mine access logs, search terms and time frames to build a fairly accurate **picture of our investigation**. Not every attacker has that kind of counter-investigative capability, but we should assume well-funded, well-staffed groups have **at least the same level of expertise as we do**. Every technique we use to track an attacker **can be turned against us** the moment we touch infrastructure they can also see.
- **The tracking features of the services themselves** are a problem too. A professional networking site's "people who viewed this profile also viewed" recommendations can **link several suspects together** if you look them all up from one account. Location-based services let mobile devices give away a lot of information without our knowledge.
- **Tracking cookies**: advertisers and social media use cookies to follow activity across many sites. Research a case while logged in to your personal social account and part of your identity could pass to a third party, possibly even the attacker. All those embedded "Like" and "Share" buttons and embedded posts carry cookies and tracking features.

## 6. The attacker is watching { #attacker-watching }

Until an incident has been scoped, assume **the attacker can see everything that happens inside the organisation**. Skilled attackers monitor email, instant messaging and other communications as they spread internally, to keep track of the investigation.

- Most email systems are tied into the domain environment (Active Directory and so on). **Lose domain admin and the mail server goes to the attacker at no extra cost** (remember how, in the Lesson 5.8 lab, the attacker checked the domain admin accounts first).
- Taking over the other side's lines of communication has been a basic tenet of war and espionage for thousands of years. Only the methods have changed.
- So the investigation team communicates over **a separate channel outside internal email and chat** (separate accounts, separate devices, phone), and keeps only things the attacker could safely read on internal channels. Like the "Moscow Rules" that intelligence officers working in Moscow during the Cold War are said to have followed, **assume you and your environment are under surveillance**.

## 7. Blocking too early { #premature-block }

This is the hardest principle to "sell" to management: **block too early and you can lose the chance of a proper recovery**. The old approach was to block a C2 server the moment it was found, or push a new signature to every IPS straight away. Attackers took a big hit for a while, then adapted. Investigators have to adapt too.

Today's skilled attackers weigh the risk of being found and keep several layers of contingency. Block C2 **before you know the full scope and the malware's full capabilities**, and you may see:

- They notice the primary C2 is gone and move to **a backup path** (another domain, another protocol) that we don't know about.
- They realise the team is closing in and **lie low**, putting off data theft and pausing beacons for days or weeks.
- Expecting to be kicked out soon, they **rush out whatever they've already staged** and take destructive steps to cover their tracks, sometimes setting off ransomware as a smoke screen.

So block **once the scope is well understood, all at once, according to plan** (alongside account resets and isolation where needed). When sharing information with system administrators, share only what's needed, and in a way that doesn't let the attacker peek at the team's intelligence.

## 8. Traffic the investigators' own kit generates { #investigator-traffic }

Logging in is a deliberate act, but a lot of traffic goes out automatically just from **plugging a device in**.

- **DHCP**: as soon as the link comes up, the device sends a `DHCPDISCOVER` or `DHCPREQUEST`. DHCP records are often the first evidence that a new device has joined the network. That applies to investigators' devices too.
- **DNS**: applications mostly start by name, so DNS follows.

Both protocols are important evidence when looking at suspicious activity, so **being able to filter out investigator-generated traffic** improves the signal-to-noise ratio. For instance, a known C2 name in the DNS logs could mean further infection, or it could be an investigator doing OSINT.

Watch out for **multicast DNS (mDNS)** too. It announces a device's services and name on the local segment over UDP 5353 (Bonjour and so on), so a laptop joining the network can send out dozens of packets. Below is what an investigator's laptop might send when it connects to the company user segment.

**(Illustrative output)**

```text
$ tshark -r user-segment.pcap -Y 'dhcp || mdns' -T fields -e ip.src -e _ws.col.Info
0.0.0.0        DHCP Request  - Transaction ID 0x5b1e0c2a  (Host Name: IR-LAPTOP-JPARK)
10.10.6.118    Standard query response 0x0000 PTR, cache flush IR-LAPTOP-JPARK.local
10.10.6.118    Standard query response 0x0000 TXT "model=MacBookPro18,3" "osxvers=24"
10.10.6.118    Standard query 0x0000 PTR _companion-link._tcp.local, PTR _googlecast._tcp.local
10.10.6.118    Standard query response 0x0000 SRV 0 0 7000 Jihyun-Parks-MacBook-Pro.local
```

Device name, model, OS version, even the user's name. To an attacker who controls the user segment, it's as good as a notification that "the investigator's laptop has arrived".

!!! info "[Changed] mDNS and UPnP"
    Some material lumps mDNS in with "UPnP", but UPnP device discovery uses a different protocol, **SSDP** (UDP 1900). What they have in common is broadcasting device information widely on the local segment.

There's **invisible background traffic** as well. Software does things like this without the user knowing:

- **Checking for new versions**: sometimes through one place, such as an app store, but many developers have their own version-check systems.
- **Sending usage statistics**: agreed to briefly at install time, then sent continuously.
- **Licence checks** and anti-piracy measures

Most of it uses HTTP or HTTPS, because that gets through almost anywhere. Accept that this traffic **can never be eliminated completely**; what matters is to **minimise it, then be able to understand and explain what's left**. You also need to know how proxies, firewalls and routers change it. **Outbound connection blockers** such as Little Snitch on macOS, GlassWire on Windows and OpenSnitch on Linux can help stop traffic "leaking", but **know the tool inside out** before using it in a real investigation. A tool you don't understand can leak information itself.

## 9. Reducing the risk { #mitigations }

There's no perfect solution, but there are ways to make the risks less severe.

- **Research through third-party services**: using services outside the victim's network (passive DNS, WHOIS history, reputation services and so on) lets our research **blend into background noise** from the attacker's point of view. These services often add value too, with bigger datasets and historical records.
- **Caches and archives**: they put distance between you and the original server, but first check, as in section 4.4, for **resources loaded straight from the original server**.
- **Proxies, VPNs and Tor**: they hide where you're coming from, but have their own fingerprints. The list of Tor exit nodes is public, for instance, so the attacker can easily tell a visitor came through Tor.
- **Match the attacker's level**: with an attacker who uses single-operation domains, **any lookup at all** is a signal. In that case, stick to data that's already been collected (passive DNS, shared threat intelligence).
- **Work out what needs to be online**: as the saying goes, a computer encased in concrete at the bottom of the ocean is secure but useless. Cutting everything off isn't the answer. Separate what's essential, what's just convenient, and what works offline.
- **A separate connection**: when internet research is genuinely needed, use **a connection with no direct link to the victim organisation (or, for an external response team, to the team itself)**. The simplest option is keeping an **LTE/5G hotspot** in the go bag. Another is a dedicated wired line just for the response team. As with the second visit in section 4.3, make sure the research browser's language and time zone don't link back to the organisation either.

!!! danger "Don't do internet research from the forensic workstation"
    The risk of compromising the entire analysis is far too great. Don't save a little time only to become the "lesson learned" at the end of the investigation. Do internet research on separate equipment and a separate connection.

## 10. Our own intelligence needs protecting too { #protect-intel }

The threat intelligence we produce during an investigation (indicators, analysis results) is **enormously useful** to the attacker. If they see it, they gain places to hide and time to do it. After Mandiant published its APT1 report in 2013, there were indeed reports of the group retooling and moving to new infrastructure. So **keep our intelligence as tightly held as possible** (see the sharing rules in Lesson 5.11).

To gauge the impact of losing indicators, use David Bianco's **Pyramid of Pain**. The higher up, the harder an indicator is for the attacker to change, and so the more valuable it is to us.

| Level (bottom → top) | Example | Effort for the attacker to change it |
| --- | --- | --- |
| Hash values | SHA-256 of an executable | Trivial (change one byte) |
| IP addresses | 203.0.113.80 | Easy |
| Domain names | `update-cdn.example` | Simple (a little money and time to register) |
| Network/host artefacts | Header order, protocol structure (Lesson 5.8), registry keys | Annoying |
| Tools | A particular RAT, custom tooling | Challenging (build or acquire new ones) |
| Tactics, techniques and procedures (TTPs) | How they actually operate | Tough |

If the attacker knows we only have **IPs and domains**, they just change them. But if they find out we understand **the protocol structure or their TTPs**, which they can't easily change, **the leak itself is a serious loss**. Keep this table in mind when deciding what to share.

## 11. Updates as of 2026 { #updates-2026 }

- **[Supplement] The end of search-engine caches**: Google's search cache, which investigators often used to "look from a distance", lost its links in 2024, and in September that year even the `cache:` operator was removed. Other services such as internet archives are used now, and the caution in section 4.4 applies to them just the same.
- **[Supplement] DoH in browsers**: if the research browser uses DNS over HTTPS, its DNS queries go to **the DoH provider** rather than the company or carrier resolver, and the attacker's DNS sees the provider's address. There are pros and cons, so know which path your names are resolved through.
- **[Supplement] Referrer policy**: browsers today send **only the origin** to other sites by default (`http://webcache.example/` in the lab). In the past the full URL went, sometimes leaking search terms or internal paths. A research browser can also be set to send no referrer at all.

## 12. Summary { #summary }

- Network investigations happen in a **live environment**, and **investigative actions themselves can be visible to the attacker**.
- DNS lookups reveal **the organisation** via the resolver, DGA name lookups reveal **which generation is being analysed**, and automatic SIEM reverse lookups reveal **how mature the defences are**.
- Web visits leave the IP, language, **time zone** and even screen details. Even through a cache, loading resources from the original server leaks.
- Investigative actions show up **in the company's own logs, looking like infection**. Record them in the case log so they can be filtered out later.
- Assume internal communications are being watched, and remember that **blocking too early** drives attackers to backup paths and lying low.
- Use a separate connection, a research browser and third-party services, and **never do internet research from the forensic workstation**.
- The higher our intelligence sits on the Pyramid of Pain, the more valuable it is, and the bigger the loss if it leaks.

## Review questions { #review }

**Question 1. (DNS lookups)** Someone says, "I only ran one `nslookup` from an office PC. Our PC's address doesn't go to the attacker, does it?" How do you respond?

??? success "Answer and explanation"
    True, what the attacker's authoritative DNS sees is the **resolver's address**, not the PC's (lab section 4.2). But the company resolver's address means **the company**, and the infected PCs use the same resolver. On top of that, the name looked up (especially a DGA name only used last week) reveals what's being analysed. Where possible, use data that's already been collected, such as passive DNS, instead.

**Question 2. (Research browser)** You opened the attacker's site from an LTE hotspot, in a browser with a different language and time zone. Is that completely safe now?

??? success "Answer and explanation"
    **No.** There are fewer clues linking back to the organisation (IP, language, time zone), but **the visit itself** is still recorded. With a single-operation domain, the mere existence of a visitor is a signal. And consistent browser traits (User-Agent, screen size and so on) tie several visits together. Decide whether to visit based on the attacker's skill level and the nature of the domain.

**Question 3. (Caches)** If you view the attacker's page through a web cache, can you say you never connected to the attacker's server?

??? success "Answer and explanation"
    **Not necessarily.** If the stored copy loads resources such as images or scripts from the original server, the browser connects to the attacker directly, and the referrer even tells them "someone's viewing this through a cache" (lab section 4.4). Asking an archive to save a fresh copy also triggers a connection to the original server.

**Question 4. (When to block)** Management says, "If you've found the C2 IP, block it now." How do you explain?

??? success "Answer and explanation"
    Block before you know the scope and the malware's capabilities, and the attacker may **move to a backup path we don't know about, lie low, or rush out data and wipe their tracks**. That can make the damage worse and the recovery slower. Explain that it's more effective to step up monitoring while scoping, then block **all at once, according to plan**, alongside account resets and isolation. That said, if data theft or destruction is under way, blocking immediately may be the right call.

**Question 5. (Contaminated logs)** Three weeks later you pull the list of PCs that looked up the C2 name from the DNS logs, and one PC you believe is clean is on it. What do you check first?

??? success "Answer and explanation"
    Start with **the investigation team's activity records**. Check the case log for whether an investigator did lookups or visits from that PC (or address) at that time (lab section 4.5). If investigative actions weren't recorded, you'll have to check separately whether it was infected, which takes much longer.

**Question 6. (Pyramid of Pain)** You're about to share indicators with a partner organisation. Which needs more care: a list of hashes and IPs, or your protocol structure analysis?

??? success "Answer and explanation"
    **The protocol structure analysis** (network artefacts and tool level). Hashes and IPs are easy for the attacker to change, so a leak costs little; structural indicators are hard to change and therefore valuable, and if the attacker learns we know them, they'll try to change the tool itself. Narrow the sharing audience and attach a sharing label (TLP) (Lesson 5.11).

## References { #references }

- Tools used in the working environment: Linux network namespaces, Python 3.13, Chromium 158 (Playwright), dig, tcpdump, tshark 4.2.2. Output was produced on the afternoon of 14 December 2026 (KST).
- David J. Bianco, [The Pyramid of Pain](https://detect-respond.blogspot.com/2013/03/the-pyramid-of-pain.html) (2013). Checked: 14 December 2026.
- Google Cloud (Mandiant), [Mandiant Exposes APT1](https://cloud.google.com/blog/topics/threat-intelligence/mandiant-exposes-apt1-chinas-cyber-espionage-units/). Checked: 14 December 2026.
- Search Engine Land, [Google Search completely kills the cache feature](https://searchengineland.com/google-search-completely-kills-the-cache-feature-446904) (September 2024). Checked: 14 December 2026.
- RFC 6762, [Multicast DNS](https://www.rfc-editor.org/rfc/rfc6762). Checked: 14 December 2026.
- MDN, [Referrer-Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy) (default `strict-origin-when-cross-origin`). Checked: 14 December 2026.
- Tor Project, [Tor bulk exit list](https://check.torproject.org/torbulkexitlist) (public list of exit nodes). Checked: 14 December 2026.
- In this series: [Lesson 1.11](../part-1/network-evidence-acquisition.md) (evidence acquisition and sensor placement), [Lesson 2.7](../part-2/dns-investigation.md) (DGAs and DNS investigation), [Lesson 5.8](protocol-reversing.md) (building indicators), [Lesson 5.9](lab-protocol-reversing.md) (indicator lists).

!!! note "About this page"
    These are personal study notes, rewritten from a range of learning materials. The lab was run with the scripts on this page; only the part marked **(Illustrative output)** was constructed for explanation. The case, names and addresses are hypothetical.
