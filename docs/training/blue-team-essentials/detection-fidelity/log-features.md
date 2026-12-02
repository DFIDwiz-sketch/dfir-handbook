---
title: "Log Features — What a Field Is Worth, High- vs Low-Feature Logs, Choosing Tools That See More, and Picking the Most Parseable Format"
tags:
  - training
  - blue-team
  - soc
  - detection-engineering
  - log-analysis
  - parsing
---

# Log Features — What a Field Is Worth, High- vs Low-Feature Logs, Choosing Tools That See More, and Picking the Most Parseable Format { #log-features }

!!! abstract "What this page covers"
    The previous page ended with "give your analytics the best chance: the right tool, full logging, a parseable format, enrichment, then the rule". This page works through the first three of those steps. **Features**: what a log field (also called an attribute or feature) is, why every analytic is really a test on fields, and why more security-relevant fields mean a higher *potential* fidelity — but not an obligation to use them all. **High- versus low-feature logs**: the same malicious download seen as an HTTP log (about twenty fields) and as a DNS log (six fields), each read field by field, with the "what would make me suspicious here?" list for each, and a comparison table across Zeek `conn`/`dns`/`http`/`ssl`, a web proxy, a firewall, Windows 5156 and Sysmon events 1, 3 and 22. **Which tool sees the most**: why one engine can break HTTP into a dozen fields and another into thirty, shown with an older Snort 2-style rule and a current Suricata rule for the same idea, explained token by token, plus "your tool can probably log more than it does by default" with concrete examples. **The most parseable format**: the Windows DNS server's text debug log versus its structured analytical event channel, with a debug-log line taken apart token by token, the regular expression you would need to parse it, and the same query as a structured event — and why a broken parser silently switches rules off. The 2026 view and practice questions at the end.

!!! note "Labels"
    **[Supplement]** = practical material you need to know, **[Correction]** = a commonly repeated claim that is wrong or outdated, **[Changed]**/**[Caution]** = what has changed recently and what is risky to do the old way. The organisation (Saltbush Freight), hostnames, accounts, domains, IPs, hashes, rule IDs and all figures are invented for illustration (`.example`, documentation and private IPs).

## The 8 key points { #key-points }

1. Every log breaks down into **fields**. Security people call them fields or attributes; data scientists call them **features**. They all mean the same thing: a named piece of information you can test.
2. Every analytic is a **test on fields** — "does `query` equal X", "is `user_agent` like Y". A field that is not there cannot be tested, so the fields a log carries set the ceiling on how good any rule over it can be.
3. **More security-relevant features = higher potential fidelity.** More fields give you more ways to separate evil from normal. "Potential" matters: having twenty fields does not mean the rule should use twenty conditions — that is over-specification and leads to false negatives.
4. **High-feature logs** (HTTP, proxy, EDR process events) describe *how* something happened; **low-feature logs** (DNS, firewall, flow) mostly say *that* it happened. Low-feature logs usually only alert well when matched against threat intelligence — or after enrichment.
5. The same malicious download can look harmless in a DNS log and obviously suspicious in an HTTP log: an old-Windows user agent, a random-looking path, an executable file, a DOS-executable MIME type, an unusual destination.
6. **Tools differ in how finely they break data down.** An engine that exposes separate HTTP fields (user agent, host, content type, response body…) lets you write far more precise rules than one that only exposes "the header". Compare tools on this when you buy, and check that the tools you own are logging everything they can — defaults often leave security-relevant fields off.
7. **Choose the most parseable output format.** If the data is not parsed into fields, no rule can fire on it: you cannot match `source_ip` if there is no `source_ip`. Prefer structured output (key-value, JSON, XML event channels) over free text that needs fragile regular expressions.
8. Windows DNS is the classic example: the text **debug log** needs several regexes and breaks easily; the **analytical** event channel gives named fields. Pick the structured option every time, and monitor parsers, because a broken parser fails silently.

## Why this matters in a SOC { #why }

When a detection engineer says "we can't write a good rule for that", the reason is nearly always one of three things: the log does not *have* the field that would separate good from bad, the tool *could* produce it but nobody turned it on, or the field exists but the SIEM never *parsed* it. All three are fixable — but only if someone asks the question before writing the rule. An analyst who understands features can look at a noisy alert and say "this needs the user agent and the MIME type, and our firewall logs will never give us those; let's build it on the proxy logs instead". That one sentence can turn a rule with 2% precision into one with 60%.

It also changes how you look at logs during triage. Faced with a single DNS entry, you know you are looking at a low-feature log and should go and find the matching high-feature log (proxy, EDR, Zeek HTTP) before deciding anything.

## What a feature is { #what }

Think of a witness describing someone they saw. "A person in a coat" gives the police almost nothing to work with: thousands of people match. "A tall person in a long green coat, carrying a red umbrella, limping on the left leg, at 7:40 pm, near platform 3" lets them pick one person out of a crowd. Each detail is a **feature**. The more distinctive features a description has, the easier it is to separate the person you want from everyone else.

Logs work the same way. When the SIEM ingests a log, it splits it into named fields — `source_ip`, `user`, `query`, `user_agent`. These are what security tools call **fields** or **attributes**, and what data science calls **features**. This page uses the words interchangeably.

Here is a typical DNS query broken into its most common features:

```text
query      = updates.brightmeadow.example
query_type = A
answer     = 203.0.113.45
```

Three features: *what* was asked for, *what kind* of record, and *what came back*. What can you build on that?

- Is `query` on a known-bad domain list? (Threat intelligence match.)
- Is `answer` on a known-bad IP list? (Threat intelligence match.)
- Is `query_type` unusual for this client (lots of `TXT` lookups, for example)?

That is about it. If the domain is new and on nobody's list, nothing here separates it from the thousands of other lookups that minute. The general rule follows: **the more features a log type has, the more logical tests you can combine to recognise a malicious condition.** Features are raw material; an analytic is what you build from them.

!!! tip "[Supplement] \"Security-relevant\" matters as much as \"more\""
    A log with fifty fields about disk performance is not high-feature *for security*. What counts is fields that differ between malicious and normal activity: who, what program, what command, what was transferred, to where, how it identified itself. When you assess a log source, count those, not the total.

## High-feature logs { #high-feature }

Here is an HTTP transaction captured by a network sensor (Zeek-style `http.log`, shown as `name = value` for readability). It is a malware download — the same kind of first-stage payload fetch that banking trojans and loaders have used for years.

```text
ts                 = 2026-11-18T02:57:41.118Z
id.orig_h          = 10.20.4.33
id.orig_p          = 51544
id.resp_h          = 203.0.113.45
id.resp_p          = 80
method             = GET
host               = brightmeadow-marketing.example
uri                = /06yF2OmyV8/
version            = 1.1
referrer           = -
user_agent         = Mozilla/5.0 (Windows NT 6.1; WOW64; Trident/7.0; rv:11.0) like Gecko
request_body_len   = 0
response_body_len  = 418304
status_code        = 200
status_msg         = OK
resp_filenames     = HoNCeiIoGn.exe
resp_mime_types    = application/x-dosexec
```

Field by field, and what each could tell an analytic:

| Field | Value | What it says | Suspicious? |
| --- | --- | --- | --- |
| `id.orig_h` | `10.20.4.33` | The internal client that asked | Who to investigate |
| `id.resp_h` / `id.resp_p` | `203.0.113.45` / `80` | Server and port | Plain HTTP for a file download is already a little unusual in 2026 |
| `method` | `GET` | Fetching something | Normal by itself |
| `host` | `brightmeadow-marketing.example` | Site name from the `Host` header | A marketing-company site serving an executable is odd; imagine it sat under a country-code TLD your staff almost never visit — not evil in itself, but unusual |
| `uri` | `/06yF2OmyV8/` | The path | Ten random-looking characters, no file extension — typical of generated malware URLs |
| `referrer` | `-` | No referring page | The user did not click a link on a web page; something (a document macro, a script) fetched it directly |
| `user_agent` | `... Windows NT 6.1 ... Trident/7.0 ...` | Client software | `Windows NT 6.1` is Windows 7 and `Trident/7.0` is Internet Explorer 11 — if your fleet is Windows 11 with Edge, this string is either a very old machine or code pretending to be a browser |
| `response_body_len` | `418304` | Size downloaded | About 400 KB — plausible for a small loader |
| `status_code` | `200` | Success | The download worked |
| `resp_filenames` | `HoNCeiIoGn.exe` | File name | Random-case name with `.exe` |
| `resp_mime_types` | `application/x-dosexec` | What the sensor saw in the content | A Windows executable, identified from the file bytes, not just the name |

That is "an awesome level of detail". At least six separate fields each nudge towards "suspicious", and no threat intelligence was needed. In ATT&CK terms this is **T1105** (Ingress Tool Transfer) over **T1071.001** (Application Layer Protocol: Web Protocols), and if a user opened a malicious attachment to trigger it, **T1204.002** (User Execution: Malicious File).

### More features ≠ use them all { #not-all }

Having many fields is about **options**, not about stacking every condition into one rule. Compare:

```text
RULE A (two features, robust)
  WHEN http.resp_mime_types == "application/x-dosexec"
   AND http.host NOT IN approved_software_download_domains
  THEN alert

RULE B (eight features, brittle)
  WHEN http.method == "GET"
   AND http.uri MATCHES "^/[A-Za-z0-9]{10}/$"
   AND http.referrer == "-"
   AND http.user_agent CONTAINS "Windows NT 6.1"
   AND http.status_code == 200
   AND http.resp_filenames ENDS WITH ".exe"
   AND http.resp_mime_types == "application/x-dosexec"
   AND http.host ENDS WITH ".nl"
  THEN alert
```

Reading them in plain words: rule A says "alert whenever an executable is downloaded from a site that isn't on our approved software list". Rule B says "alert only when an executable is fetched with a GET, from a path of exactly ten letters and digits, with no referrer, by a Windows 7 user agent, successfully, with a name ending in `.exe`, from a `.nl` domain".

Rule B matches this one sample perfectly and almost nothing else. The next variant of the same malware uses a twelve-character path, a Windows 10 user agent, a `.dll` name or a different country, and rule B is silent — a false negative. Rule A uses the two features that matter most (what was downloaded and from where) and will catch every variant, at the cost of a manageable number of benign downloads you can tune out with the approved list. That is the over-specification trap from the previous page, now seen through features. Sometimes you *will* need several conditions, but every condition you add should be one you can justify.

## Low-feature logs { #low-feature }

Now the DNS lookup that happened a fraction of a second before that same download:

```text
ts             = 2026-11-18T02:57:41.071Z
id.orig_h      = 10.20.4.33
id.resp_h      = 10.20.0.10
id.resp_p      = 53
query          = brightmeadow-marketing.example
qtype_name     = A
answers        = 203.0.113.45
TTLs           = 900
```

Field by field: `id.orig_h` — the same client. `id.resp_h`/`id.resp_p` — the internal DNS server on port 53. `query` — the name looked up. `qtype_name` `A` — an IPv4 address was wanted. `answers` — the IP returned. `TTLs` `900` — the answer may be cached for 15 minutes.

Not very exciting. Unless `brightmeadow-marketing.example` or `203.0.113.45` is already on a threat-intelligence list, nothing here would make a rule fire, and a human scrolling past would not stop either. Every warning sign from the HTTP log — the user agent, the executable, the MIME type, the random path, the missing referrer — simply does not exist in this log type. The DNS log records **that** a name was resolved, not **why** or **what happened next**.

This does not make DNS logs useless — far from it. They are cheap, almost universal, they cover traffic that never reaches a proxy, and they are perfect for threat-intelligence matching, newly-seen-domain checks and DNS-specific abuse (tunnelling, algorithmically generated domains). It means that for many questions, a DNS log alone cannot give you a high-fidelity rule — you either correlate it with a richer log or **enrich** it, which is the subject of the next page.

!!! tip "[Supplement] Triage habit: from low-feature to high-feature"
    When an alert fires on a low-feature log (DNS, firewall, flow), your first move is to find the **high-feature log for the same moment**: the proxy or Zeek HTTP entry for the same client and destination, the EDR process that made the connection (Sysmon event 3 or 22 has the `Image` field), the email that delivered the link. Ten minutes of pivoting usually turns "an IP on a list" into a clear verdict.

## Comparing common log types by features { #comparison }

The same idea across the log types a SOC usually has. The "security-relevant features" column is a rough count of fields that genuinely help separate malicious from normal.

| Log type | Typical security-relevant features | Roughly how many | What you can detect from the log alone |
| --- | --- | --- | --- |
| Firewall allow/deny (e.g. Windows `pfirewall.log`, perimeter firewall) | time, action, protocol, src/dst IP, src/dst port, bytes | ~8 | Known-bad IPs, policy violations, port scans, blocked egress |
| Windows **5156** (Windows Filtering Platform allowed a connection) | process path, src/dst IP and port, protocol, direction | ~8 | Which *program* made a connection — a big step up from a plain firewall log |
| Zeek `conn.log` (flow) | IPs, ports, protocol, service, duration, bytes each way, connection state, history | ~12 | Beaconing, unusual volumes, long connections, odd ports |
| Zeek `dns.log` / Sysmon event **22** | query, type, answers, TTL, rcode (+ `Image` and `ProcessId` in Sysmon 22) | ~6–8 | TI matches, DGA-like names, tunnelling by volume/length; Sysmon 22 adds *which process* asked |
| Zeek `ssl.log` (TLS) | version, cipher, server name (SNI), certificate details, JA3/JA4 fingerprints (with packages) | ~10 | Self-signed or odd certificates, rare fingerprints, SNI mismatches — without decrypting |
| Zeek `http.log` / web proxy | method, host, URI, referrer, user agent, status, sizes, MIME types, file names (+ user and category on a proxy) | ~20 | Malicious downloads, odd user agents, C2 URI patterns, exploit kits |
| Sysmon event **3** (network connection) | process image, user, src/dst IP and port, protocol, initiated | ~10 | Unexpected programs talking to the internet (e.g. `rundll32.exe` connecting out) |
| Sysmon event **1** / EDR process event | image, command line, parent image and command line, user, integrity level, hashes, current directory | ~15+ | Most living-off-the-land techniques, encoded PowerShell, Office spawning shells |

About the Windows and Sysmon IDs in that table:

- **5156** — "The Windows Filtering Platform has permitted a connection." It fires on a host whenever a connection is allowed, if "Audit Filtering Platform Connection" is enabled. It is very high volume (often too much to collect everywhere), but it names the **application** that made the connection — something no perimeter firewall can see. Attackers care because it ties their C2 traffic to their implant's process.
- **Sysmon 1** — process creation, with command line, parent and hashes. Attackers care because almost every hands-on-keyboard step runs a process.
- **Sysmon 3** — network connection by a process (off for most processes in many configurations because of volume). Attackers care because it links a binary to an outbound connection.
- **Sysmon 22** — a DNS query made through the Windows DNS client, recorded with the process that made it. Attackers care because it reveals which program resolved their C2 domain, even when the network sensor only saw the DNS server asking.

The pattern: **the closer the sensor is to the thing that acted (the process, the user, the application protocol), the more features you get.** Perimeter logs are cheap and broad; endpoint and application logs are rich.

!!! warning "[Caution] Encryption strips features"
    The rich HTTP example only exists because the download was plain HTTP. Most web traffic today is HTTPS, and without TLS inspection a network sensor sees only the `ssl.log` features: server name, certificate, fingerprint, sizes — not the path, the user agent or the file. If you need HTTP-level features for HTTPS traffic, they come from a decrypting proxy or secure web gateway, or from the endpoint (EDR, browser telemetry). Know which of your HTTP rules are blind to encrypted traffic.

## Which tool produces the most security-relevant data? { #which-tool }

If more security-relevant fields are better, the next question is: what data are your tools actually giving you? Suppose you are choosing between two network detection engines. One can only split an HTTP transaction into a handful of pieces; the other can split it into thirty. The second will let you write higher-fidelity rules, because each rule can point at exactly the part of the transaction it cares about.

A clear historical example is the HTTP inspection in two well-known open-source IDS engines. In the older Snort 2 rule language, HTTP content could be matched in about a dozen areas — the client body, cookie (normalised and raw), header (normalised and raw), method, URI (normalised and raw), status code and status message. Suricata breaks the same transaction into many more separate buffers: on the request side the URI, raw URI, method, request line, body, headers, raw headers, header *names*, cookie, user agent, host, raw host, accept, accept-language, accept-encoding, referer, connection, content type, content length, protocol and start of the request; on the response side the status code and message, response line, headers, cookie, body, decoded file data, content type and content length.

Why does that matter? Look at the same idea written both ways.

```text
# Older engine: user agent only reachable as part of "the header"
alert tcp $HOME_NET any -> $EXTERNAL_NET 80 (msg:"Old IE user agent"; flow:to_server,established; content:"Windows NT 6.1"; http_header; content:"Trident/7.0"; http_header; sid:1000101; rev:1;)

# Current Suricata: each request field is its own buffer
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"SBF detect: Windows 7 / IE11 user agent fetching a random 10-char path"; flow:established,to_server; http.method; content:"GET"; http.user_agent; content:"Windows NT 6.1"; content:"Trident/7.0"; distance:0; http.uri; pcre:"/^\/[A-Za-z0-9]{10}\/$/"; classtype:trojan-activity; sid:1000102; rev:1;)
```

The first rule, piece by piece:

- `alert tcp ... 80` — the old engine is told "TCP to port 80" and its HTTP preprocessor finds the HTTP inside.
- `content:"Windows NT 6.1"; http_header;` — look for that text **anywhere in the headers**. It could be in the `User-Agent`, but also in a cookie value, a `Referer` URL or any other header. Each extra place it can match is a potential false positive.

The second rule, piece by piece:

- `alert http` — use the HTTP parser; port does not matter (`any`), so HTTP on 8080 or 8000 is covered too.
- `flow:established,to_server;` — only client-to-server traffic on an established connection.
- `http.method; content:"GET";` — the method buffer must be `GET`.
- `http.user_agent; content:"Windows NT 6.1"; content:"Trident/7.0"; distance:0;` — **only** the `User-Agent` value, and the second string must come after the first. A cookie containing `Windows NT 6.1` no longer matches.
- `http.uri; pcre:"/^\/[A-Za-z0-9]{10}\/$/";` — the path, and only the path, must be a slash, exactly ten letters or digits, and a closing slash.
- `classtype`, `sid`, `rev` — category, unique local rule ID, revision.

The current engine's rule is both **more sensitive** (any port) and **more specific** (each test aimed at exactly the right field). That is what "more features" buys you at the tool level. The same comparison applies to every product category: EDRs differ in whether they record command lines, parent command lines, module loads and script content; proxies differ in whether they log full URLs, user agents and MIME types; email gateways differ in whether they log attachment hashes and URL rewrites.

### Your tool can probably log more than it does { #defaults }

Before you buy anything, check whether the tools you already have are hiding fields behind defaults. Security tools often ship with conservative logging to save disk and CPU. Typical examples:

| Tool | Default | What you can turn on | Why it matters |
| --- | --- | --- | --- |
| Windows process creation (**4688**) | Logs the new process, **not** the command line | "Include command line in process creation events" policy | Without it, `powershell.exe` run by an admin and by an attacker look identical |
| PowerShell | Minimal logging | Script block logging (event **4104**), module logging | Records the actual code run, including decoded content |
| Sysmon | Only what the configuration asks for | A tuned configuration with hashes, network and DNS events | Sysmon with no configuration records very little useful detail |
| Web proxy | Often host and status only | Full URL, user agent, referer, MIME type, bytes | These are exactly the features in the HTTP example |
| Suricata `eve.json` | Standard HTTP fields | Extended HTTP logging and custom header lists | More fields for hunting and SIEM rules |
| Windows DNS server | Nothing logged | Analytical event channel (see below) | No DNS server logs means no DNS visibility from Windows DNS at all |

About the two Windows IDs: **4688** ("A new process has been created") fires on the host for every process start when "Audit Process Creation" is enabled; attackers care because every tool they run, including built-in ones, creates one. **4104** (PowerShell script block logging) records the text of PowerShell code as it is compiled, including code that was base64-encoded on the command line; attackers care because PowerShell is one of their favourite tools (ATT&CK **T1059.001**), and 4104 shows what it actually did.

The rule of thumb: **read the manual for every log source and compare what it *can* produce with what you are *receiving*.** The difference is often the cheapest fidelity improvement you will ever make.

## Select the most parseable output format { #parseable }

Earlier pages showed that parsing affects how fast you can search. It matters just as much for alerting, because analytics key off fields. However good your rule is, if the incoming data is not split into fields correctly, the rule cannot fire. **You cannot match against the `source_ip` field if there is no `source_ip` field.** Worse, it fails silently: no error, just no alerts.

Windows DNS server logging is the classic example of choosing between a messy and a clean format for the same data.

### Option 1: the text debug log { #debug-log }

The older method writes a plain text file (by default `dns.log` under `%windir%\System32\dns`). A query received from a client looks like this:

```text
11/18/2026 2:57:41 AM 0E2C PACKET  000000D4A2F81B20 UDP Rcv 10.20.4.33      9f3a   Q [0001   D   NOERROR] A      (22)brightmeadow-marketing(7)example(0)
```

Token by token:

| Token | Meaning |
| --- | --- |
| `11/18/2026 2:57:41 AM` | Date and time — in the **server's regional format** (a server set to another locale writes it differently) and in local time |
| `0E2C` | Thread ID |
| `PACKET` | Context: a packet event (other contexts exist, with different layouts) |
| `000000D4A2F81B20` | Internal packet identifier |
| `UDP` | Transport |
| `Rcv` | Direction: received (`Snd` for sent) |
| `10.20.4.33` | The remote IP — the client here, because it was received |
| `9f3a` | DNS transaction ID |
| (blank) / `R` | A blank here means a query; `R` would mean a response |
| `Q` | Opcode: standard query |
| `[0001   D   NOERROR]` | Flags as hex, then flag letters (`D` = recursion desired), then the response code |
| `A` | Record type |
| `(22)brightmeadow-marketing(7)example(0)` | The name in **wire format**: each label is preceded by its length in brackets, ending with `(0)` |

To get a usable `query` field you need to undo that last token. A regular expression that captures the main fields:

```text
^(?<date>\S+)\s+(?<time>\S+\s[AP]M)\s+(?<thread>[0-9A-F]+)\s+PACKET\s+\S+\s+(?<proto>UDP|TCP)\s+(?<direction>Rcv|Snd)\s+(?<remote_ip>\S+)\s+(?<xid>[0-9a-f]+)\s+(?<qr>R?)\s*(?<opcode>[QNU?])\s+\[(?<flags>[^\]]+)\]\s+(?<qtype>\S+)\s+(?<qname_raw>\S+)$
```

Piece by piece: `^` start of line; `(?<date>\S+)` the date as a run of non-spaces; `(?<time>\S+\s[AP]M)` the time plus `AM`/`PM`; `(?<thread>[0-9A-F]+)` hex thread ID; `PACKET` the literal context word (lines with other contexts will **not** match — a separate expression is needed for each); `\S+` the packet ID, skipped; `(?<proto>UDP|TCP)` and `(?<direction>Rcv|Snd)`; `(?<remote_ip>\S+)`; `(?<xid>[0-9a-f]+)` the transaction ID; `(?<qr>R?)` an optional `R`; `(?<opcode>[QNU?])` the opcode letter; `\[(?<flags>[^\]]+)\]` everything inside the square brackets; `(?<qtype>\S+)` the record type; `(?<qname_raw>\S+)$` the wire-format name to the end of the line.

Then a second step converts the name:

```text
(22)brightmeadow-marketing(7)example(0)
  -> replace each "(N)" in the middle with "."
  -> strip the first "(N)" and the trailing "(0)"
  -> brightmeadow-marketing.example
```

Does it match?

- `11/18/2026 2:57:41 AM 0E2C PACKET  ... UDP Rcv 10.20.4.33 9f3a   Q [0001   D   NOERROR] A (22)brightmeadow-marketing(7)example(0)` — **yes**.
- `18/11/2026 02:57:41 0E2C PACKET ...` (a server with a 24-hour locale) — **no**: there is no `AM`/`PM`, so `time` fails and the whole line is dropped.
- `11/18/2026 2:57:42 AM 0E2C EVENT   The DNS server has started.` — **no**: different context, different layout.
- A response line where Windows adds extra detail sections (when the "details" option is on) — **no**: it spans multiple lines.

Every one of those "no" results is a log your rules will never see. That is the problem with free-text formats: several regexes, each tied to a layout that changes with settings, locale and software version.

### Option 2: the analytical event channel { #analytical-log }

Since Windows Server 2012 R2 (with an update) the DNS server can write to the **Microsoft-Windows-DNSServer/Analytical** event channel instead. It is off by default, is written through Event Tracing for Windows (ETW), and Microsoft documents only a small performance cost except at very high query rates. Each event type has a documented set of named fields. Event **256** records a query received, **257** a response sent successfully, **258** a failure response, **259** an ignored query, **260** a recursive query sent out and **261** a recursive response received.

The same query as event 256, once collected:

```text
EventID:     256
Provider:    Microsoft-Windows-DNSServer
Channel:     Microsoft-Windows-DNSServer/Analytical
TimeCreated: 2026-11-18T02:57:41.071Z
TCP:         0
Source:      10.20.4.33
InterfaceIP: 10.20.0.10
RD:          1
QNAME:       brightmeadow-marketing.example.
QTYPE:       1
XID:         40762
Port:        51544
Flags:       256
```

Field by field: `EventID` 256 — query received. `TimeCreated` — UTC in a fixed ISO format, whatever the server's locale. `TCP` 0 — it came over UDP. `Source` — the client. `InterfaceIP` — the server address it arrived on. `RD` 1 — recursion desired. `QNAME` — the name, already in dotted form (note the trailing dot of a fully qualified name). `QTYPE` 1 — the numeric record type (1 = A, 28 = AAAA, 16 = TXT). `XID` — the transaction ID in decimal. `Port` — the client's source port.

No regex. Every field has a name, the timestamp is unambiguous, and the layout does not change with locale. Which option will still parse correctly in three years? The answer is the same as for log formats in general: **choose the well-structured log every time.**

!!! tip "[Supplement] Collecting the analytical channel"
    Analytical channels are ETW traces, not ordinary event logs, so not every log agent can read them directly. Check that your collector supports ETW providers (many current agents and SIEM integrations do). Where Windows DNS server logging is impractical, good alternatives are a network sensor such as Zeek on the DNS server's segment, Sysmon event 22 on clients (which also gives the requesting process), or a protective DNS/resolver service that exports structured query logs.

### When parsing breaks, rules go quiet { #parser-failure }

A real-world pattern: a log source is upgraded, a field moves or changes name, the parser stops filling `remote_ip`, and every rule that tests `remote_ip` stops firing. Nobody notices for weeks because "no alerts" looks like "nothing bad happened". Protect against it:

- Monitor **parse failure rates** per source (events that landed with the raw message but empty key fields).
- Monitor **volume per source and per key field**: a source that sends events but suddenly has 0% populated `user` fields is broken.
- Keep one or two **test events** per critical rule (planted or replayed) and check they still alert after changes.

## Putting it to work in a SOC { #soc-use }

| Situation | Feature-thinking question | Typical action |
| --- | --- | --- |
| A rule on DNS logs is noisy | "Which field would separate the bad cases? Does DNS have it?" | Move the rule to proxy/EDR data, or add enrichment (domain age, prevalence) |
| An alert on a firewall log | "Where is the high-feature log for this moment?" | Pivot to EDR (process), proxy (URL, user agent), Sysmon 22 (process that resolved the name) |
| Choosing between two products | "How finely does each break the data into fields?" | Compare field lists and sample logs, not just feature sheets |
| A new log source onboarded | "Are all security-relevant fields switched on and parsed?" | Compare manual vs received fields; check parse rates |
| Rules suddenly silent | "Did a parser break?" | Check field population and parse-failure dashboards |

## The 2026 view { #trends }

!!! success "[2026 Current] Still valid"
    Fields as features, "more security-relevant features = more potential fidelity", the high- versus low-feature contrast between HTTP and DNS, choosing tools by how finely they break data down, checking defaults, and preferring structured output are all fundamental and unchanged. The Windows DNS analytical channel and its event IDs (256–261), Windows **4688**, **4104** and **5156**, and Sysmon events **1**, **3** and **22** are current. ATT&CK **T1105**, **T1071.001**, **T1204.002** and **T1059.001** are current IDs. Suricata's per-field HTTP buffers (`http.method`, `http.user_agent`, `http.uri` and so on) are the normal way to write HTTP rules in current releases.

!!! info "[Changed] What has changed"
    - **Snort 2 is end of life.** The Snort project announced in October 2026 that all open-source Snort 2 versions have reached end of life and that Talos no longer provides rules for them; Snort 3 is the current line. Snort 3 also redesigned its HTTP inspection with many more named buffers, so the "older engine" comparison above describes Snort 2 specifically, not current Snort. Suricata's 8.x series is current.
    - **Encryption keeps moving features off the wire.** With HTTPS almost everywhere, encrypted DNS growing and TLS 1.3 hiding more of the handshake, network sensors see fewer features than in the past. Endpoint telemetry (EDR, Sysmon) and decrypting proxies are now where most rich features come from.
    - **Schemas have made features portable.** Common schemas (Elastic Common Schema / OpenTelemetry semantic conventions, OCSF, vendor data models) mean a "user agent" field has the same name across sources, so rules can be written once. Parsers and normalisation are increasingly vendor-maintained rather than hand-written.
    - **Pipelines check parsing.** Many current SIEMs and telemetry pipelines show parse health and field coverage per source out of the box — use it.
    - **Native Sysmon.** Microsoft announced in late 2025 that Sysmon functionality would be built into Windows and began testing it in Insider builds in 2026; confirm general availability before relying on it.

!!! warning "[Caution] Wrong or risky to do the old way"
    - **Don't use every available field in one rule.** More features are options, not requirements; stacking conditions creates false negatives.
    - **Don't trust "user agent says Windows 7" alone.** User agents are trivially faked in both directions — attackers copy modern browser strings. Use it as one feature among several.
    - **Don't build new parsers on free-text logs when a structured option exists** (Windows DNS debug log versus analytical channel is the classic case). Text logs also change with locale and version.
    - **Don't assume HTTP-level rules cover HTTPS.** Without decryption or endpoint data, they are blind to most web traffic.
    - **Don't treat "no alerts" as proof of health.** Monitor parse failures and field coverage; broken parsers fail silently.

## Practice questions { #quiz }

### Question 1

An analyst is asked to write a rule for "users downloading executables from newly registered sites". Available sources are firewall logs, DNS logs from the internal resolvers, and a web proxy with full logging. Which source should the rule be built on, which fields would it use, and what would still be missing?

??? success "Answer and explanation"
    The **proxy** logs, because they are the only high-feature source for this question. They contain the downloaded content's MIME type (for example `application/x-dosexec`) and file name, the host, the URL, the user (if the proxy authenticates) and the user agent. The firewall logs only know IPs, ports and bytes; the DNS logs only know the name and the answer — neither can tell that an executable was downloaded.

    A reasonable rule uses two or three features: MIME type indicates an executable **and** the host is not on an approved software-download list (optionally **and** the user is not in IT). What is still missing is "newly registered": no log contains a domain's registration date. That must be added by **enrichment** (a domain-age lookup), which is exactly what the next page covers. Also note that HTTPS downloads are only visible if the proxy decrypts them.

### Question 2

A colleague writes a Suricata rule using `content:"curl/"; http_header;` (old style) to find command-line downloads, and complains of false positives from cookies and referer URLs that contain "curl/". Explain the cause using the idea of features, and show how a current rule would fix it.

??? success "Answer and explanation"
    The old-style rule matches the text anywhere in **the whole header block**, so it treats all headers as one big feature. Any header that happens to contain `curl/` — a cookie value, a referer such as `https://docs.example/tools/curl/` — matches. The engine *can* separate the user agent as its own feature, but the rule is not using it.

    The fix is to point the content match at the right buffer: `http.user_agent; content:"curl/"; startswith;` — now only the `User-Agent` value is checked, and only when it begins with `curl/`. This makes the rule more specific without making it less sensitive: every real curl request still matches. The general lesson: when a tool breaks data into finer features, aim each test at exactly the feature it is about.

### Question 3

After a server upgrade, the SOC notices that a rule on Windows DNS server logs ("lookups of domains on the block list") has not fired for three weeks. The DNS logs are still arriving in the SIEM. What is the likely cause, how would you confirm it, and what longer-term change would you recommend?

??? success "Answer and explanation"
    The likely cause is **parsing**. If the server uses the text debug log, its line layout can change with an upgrade, a locale or option change, and the regular expressions stop matching. Events still arrive (so volume looks fine), but `query` is no longer filled in, so a rule that tests `query` can never fire — silently.

    To confirm: search the DNS index for the last three weeks and check how many events have an empty `query` (or `remote_ip`) field compared with before the upgrade; look at a few raw messages to see what changed; replay or plant a test lookup of a block-listed name and check whether it alerts.

    Longer term: switch to the **analytical event channel** (structured named fields such as `QNAME`, `Source` and `QTYPE`, ISO timestamps that ignore locale), or to another structured DNS source (Zeek, Sysmon 22, resolver logs); and add **parse-health monitoring** — field-population and parse-failure dashboards per source, plus a regular test event for critical rules — so a broken parser is noticed in hours, not weeks.

## Related { #related }

- [Detection Outcomes, Sensitivity and Specificity](sensitivity-specificity.md) — the previous page: why separating information matters
- [Log Formats and Structure](../log-pipeline/formats-structure.md) · [Collection Methods](../log-pipeline/collection-methods.md)
- [Reading HTTP Requests](../http/reading-requests.md) · [User Agents and Cookies](../http-analysis/user-agents-cookies.md)
- [DNS Collection and Investigation](../dns/collection-and-investigation.md)
- [Process Creation Events (4688, Sysmon 1)](../important-events/process-creation.md)
- [TLS Fingerprints and TLS 1.3](../http-analysis/tls-fingerprints-tls13.md)
