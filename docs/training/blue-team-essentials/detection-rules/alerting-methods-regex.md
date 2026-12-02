---
title: "Alerting on Log Attributes — Threat-Intel Matching, Multi-Attribute Rules, Metadata and Pattern Analytics, Regular Expressions, Feature Ranking and Machine Learning"
tags:
  - training
  - blue-team
  - soc
  - detection-engineering
  - regex
  - threat-intel
---

# Alerting on Log Attributes — Threat-Intel Matching, Multi-Attribute Rules, Metadata and Pattern Analytics, Regular Expressions, Feature Ranking and Machine Learning { #alerting-methods-regex }

!!! abstract "What this page covers"
    The previous section was about getting good fields into your logs: the right tools, full logging, parseable formats and enrichment. This page starts the next question — **once the fields are there, how do you actually turn them into alerts?** It covers the **two big families of detection rules**: exact matches against lists (usually threat intelligence) and patterns, thresholds and metadata; why a list-matching rule is only as good as **the philosophy of whoever built the list**; the **threat-intel matching loop** (intel platform → exported lists → SIEM → alerts → lessons fed back) and how to keep it self-running; **combining several attributes** with positive and negative features, including why "must be present" conditions beat "must not be present" ones; **metadata analytics** (field counts, lengths, domain age, randomness) and the threshold choice they force; **pattern analytics** built with **regular expressions**, with a regex primer, three real-looking patterns taken apart token by token and tested on matching and non-matching samples; a full **walk-through of a drive-by download that drops an information stealer**, broken down by attack stage, and a **feature ranking** exercise that sorts its attributes into normal, semi-unique and potentially unique; how to **test patterns** safely in an interactive regex tester and on the command line, including regex-flavour traps; and what **machine-learning analytics** really do under the hood. Then the 2026 view and practice questions.

!!! note "Labels"
    **[Supplement]** = practical material you need to know, **[Correction]** = a commonly repeated claim that is wrong or outdated, **[Changed]**/**[Caution]** = what has changed recently and what is risky to do the old way. The organisation (Saltbush Freight), hostnames, accounts, domains, IPs, URIs, file names, counts and all figures are invented for illustration (`.example`, documentation and private IPs).

## The 8 key points { #key-points }

1. Almost every detection rule is one of two kinds: **exact match** ("is this value on a list?") or **pattern / threshold / metadata** ("does this value look like, or measure like, something bad?"). Machine-learning anomaly rules belong loosely to the second kind.
2. For list rules the logic is trivial and reliable; **the list is the problem**. Who built it, and how much did they accept false positives? A "maybe bad" list is sensitive and noisy; a "certainly bad" list is quiet and misses things.
3. Keep threat-intel matching **self-running**: feeds and your own past incidents flow into an intel platform, the platform exports lists, the SIEM checks every relevant field against them. The rule never changes; only the list does.
4. Noisy single-field matches are tuned by adding more attributes. **Positive features** (must be present) are usually better than **negative features** (must not be present), because the set of things that are absent is endless, and every exclusion is a blind spot an attacker can stand in.
5. **Metadata analytics** test a measurement of a field — count, length, age, randomness — rather than its content. They always force a threshold, and the threshold is where you trade false positives for false negatives.
6. **Pattern analytics** match the *structure* of a value with a regular expression, so they keep catching a malware family after its domains and IPs change. Too strict and they miss variants; too loose and they catch normal traffic.
7. Pick detection features by **ranking** them: normal (useless alone), semi-unique (useful in combination) and potentially unique (candidate rule) — then check each candidate against weeks of your own history before trusting it.
8. Test every regex against **both** true-positive samples and normal logs, in the **same regex flavour** your SIEM uses. Machine learning is the same feature idea at scale: extract features, find a boundary, and still choose which error to prefer.

## Why this matters in a SOC { #why }

Every alert in your queue exists because someone wrote a test against fields in a log. When the queue is full of junk, the cause is almost always one of the things on this page: a list built with a different idea of "bad" than yours, a single-field match that needed a second condition, a threshold set by guess, or a regular expression that matches far more than its author thought. When an attack is missed, the cause is often the opposite: a list that only contains last month's indicators, an exclusion that was too broad, or a pattern so specific that one changed character defeats it.

Knowing the rule families lets you read any alert and immediately ask the right question. "This is a list match — how good is the list?" "This is a threshold — who chose the number, and from what data?" "This is a regex — what else does it match?" That turns tuning from guesswork into engineering.

## The two families of rules { #two-families }

Think of a security guard at a building entrance. One way to do the job is to hold a **photo board of banned people** and compare every face to it. That is easy and reliable — the face is either on the board or not — but it only stops people somebody already photographed, and it is only as good as whoever made the board. A second way is to watch **behaviour and appearance**: someone wearing a heavy coat in summer, someone who walks past three times, someone whose badge looks home-made. That catches strangers, but it forces judgement calls — how many laps is too many?

Detection rules split the same way.

| Family | What it tests | Example | Strength | Weakness |
| --- | --- | --- | --- | --- |
| **Exact match** (list, intel match) | Is the field value exactly on a list? | `dns.query` is on the bad-domains list | Simple, fast, easy to explain, low ambiguity | Only finds what is already known; quality depends entirely on the list |
| **Pattern / threshold / metadata** | Does the value fit a shape, or does a measurement of it cross a line? | URI matches a regex; domain age < 3 days; 10 failed logons in 5 minutes | Finds variants and unknowns | You must choose a threshold or write a pattern, and it can be wrong in either direction |

Anomaly rules driven by machine learning sit loosely in the second family: something has to be "odd enough" — cross some threshold of strangeness — before it fires.

### The list is the problem, not the logic { #list-philosophy }

A list-matching rule cannot really be written wrongly. "Alert if `destination.ip` is in `bad_ips`" does exactly what it says. When such a rule floods the queue or misses an attack, look at **the list**:

- **The "anything suspicious" vendor.** Adds every IP or domain that was ever seen near something bad: scanners, shared hosting, CDN addresses, sinkholes. Very sensitive. In your SIEM it produces many hits, most of them false positives.
- **The "only if 100% confirmed" vendor.** Adds an item only after it is proven malicious. Sounds ideal, but it is effectively **over-tuned** at the source: by the time an item is "certain", the campaign may have moved on, and anything not yet confirmed is a false negative for you.
- **Your own list.** Built from your incidents. Highly relevant to you, but small, and it decays as attackers rotate infrastructure.

At Saltbush Freight, three feeds were matched against DNS logs for a week. The numbers below show how much the source matters (the rule logic was identical for all three).

| Feed | Indicators | Hits in a week | Confirmed true positives | Precision |
| --- | --- | --- | --- | --- |
| Feed A ("anything suspicious") | 2,400,000 | 1,310 | 3 | 0.2% |
| Feed B ("confirmed only") | 85,000 | 6 | 2 | 33% |
| Internal incident list | 410 | 4 | 4 | 100% |

Precision here is true positives ÷ hits (for example 3 ÷ 1,310 ≈ 0.2%). Feed A caught one true positive the others did not, so it is not worthless — but it belongs in enrichment or a low-severity "notable" bucket, not as a stand-alone alert. That is the practical way to use a sensitive list: **as a feature, not a verdict**.

## Matching attributes to threat intelligence { #intel-matching }

The simplest list rule takes fields from each new log and checks them against lists of known bad values. To keep it working for years without constant hand edits, build it as a loop.

```text
 [Threat feeds]  ----\
                      >--> [Threat-intel platform (e.g. MISP)] --exports--> [Lists in the SIEM]
 [Past incidents] ---/                                                          |
        ^                                                                       v
        |                                                      [Every new log checked: IP, domain,
        |                                                       file name, hash, URL, sender...]
        |                                                                       |
        +------------------ new indicators from cases <------------- [Alert -> analyst -> case]
```

Read it from the left: external feeds and the indicators you learned in your own past incidents both flow into a **threat-intelligence platform** (TIP) — MISP is a widely used open-source one, and many SIEMs have a basic built-in equivalent. The TIP de-duplicates, scores and ages indicators, then **exports** them as lists the SIEM can read. The SIEM checks every incoming log that contains a relevant field against the matching list. A hit becomes an alert; the analyst works it; any new indicators found in the case go back into the TIP. Nobody edits the rule — the rule says "check against the list", and the feeds and case system keep the list current.

### Worked example: one HTTP log, three lists { #intel-example }

A proxy log from Saltbush Freight, already parsed:

```text
ts                 = 2026-11-24T10:02:11Z
src_ip             = 10.20.6.44
user               = SBF\m.tran
http.method        = GET
destination_ip     = 203.0.113.91
host               = parcel-tracking-update.example
uri                = /dl/notice.pdf.exe
response_filename  = notice.pdf.exe
response_mime      = application/x-msdownload
status             = 200
```

And the lists the TIP has exported to the SIEM (heavily shortened):

```text
bad_ips.csv            bad_domains.csv                    bad_filenames.csv
-----------            ---------------                    -----------------
198.51.100.14          freemeds-pharmacy.example          invoice.pdf.exe
203.0.113.91           parcel-tracking-update.example     scan_0042.js
192.0.2.200            login-verify-portal.example        notice.pdf.exe
```

The rule, as pseudo-logic:

```text
FOR EACH proxy event e:
    IF e.destination_ip     IN bad_ips        THEN hit("ip", e.destination_ip)
    IF e.host               IN bad_domains    THEN hit("domain", e.host)
    IF e.response_filename  IN bad_filenames  THEN hit("filename", e.response_filename)
IF any hits THEN raise ALERT "Threat-intel match" WITH all hits listed
```

Line by line: for every proxy event; check the destination IP against the bad-IP list; check the `Host` value against the bad-domain list; check the downloaded file name against the bad-file-name list; if anything matched, raise one alert that lists every match. Here all three lists hit, so the alert reads:

```text
ALERT  Threat-intel match (3 indicators)   severity=high
  user=SBF\m.tran  src=10.20.6.44  host=parcel-tracking-update.example
  matches: ip=203.0.113.91 (feed B, added 2026-11-21)
           domain=parcel-tracking-update.example (internal case 2026-118)
           filename=notice.pdf.exe (feed B)
```

Three independent indicators on one event, one of them from your own incident history, is about as strong as an intel match gets. A single hit on an IP from a "maybe bad" feed would deserve far less confidence.

!!! tip "[Supplement] Lists need expiry dates"
    Indicators go stale. IPs get reassigned, domains expire and get re-registered by someone innocent, and file names like `invoice.pdf.exe` are reused by many unrelated campaigns. A good TIP gives every indicator a **first seen**, **last seen** and **expiry** or decay score, and the export only includes live ones. Hashes stay meaningful for longer than IPs; IPs on shared hosting decay fastest. Remember too that these are the cheapest things for an attacker to change — which is exactly why the rest of this page is about patterns and behaviour.

## Matching several attributes at once { #multi-attribute }

When a single-field match is too noisy, you rarely need to throw it away. Add conditions: things that **must** also be present, or things that **must not** be present, before the alert fires. These are called **positive features** and **negative features**.

Here is a typical example. A Windows component uses a fixed user-agent string when it fetches certificate revocation lists and similar files, and it normally talks only to its vendor's own domains. Malware sometimes copies that exact user-agent to blend in. A rule to catch the copycats:

```text
source      = proxy
AND user_agent = "Microsoft-CryptoAPI/10.0"
AND NOT host   = "*.microsoft.com"
```

Line by line:

- `source = proxy` — only look at proxy logs. A **positive feature**: it restricts the rule to the log type where the user-agent field exists and means what we think.
- `AND user_agent = "Microsoft-CryptoAPI/10.0"` — the exact user-agent string. Another positive feature, and the heart of the rule.
- `AND NOT host = "*.microsoft.com"` — but not when the destination is the vendor's own domain. A **negative feature**: it removes the known legitimate use.

What is left is "something that says it is the Windows crypto component, talking to a site that is not the vendor" — a clever way to turn the malware's disguise against it. Adversaries using normal web protocols for command and control map to **T1071.001** (Application Layer Protocol: Web Protocols). On Saltbush Freight's proxy, the first version of the rule (without the `NOT`) fired about 41,000 times a day; with the exclusion it fired 12 times, and the 12 split into a handful of other legitimate certificate hosts (added to the exclusion after checking) and one real infection.

### Why positive features usually beat negative ones { #positive-vs-negative }

Saying what **must be there** is precise: one string, one method, one log type. Saying what **must not be there** is open-ended, because the set of things that are not in a log is infinite. Every negative feature you add is a description of where the rule is blind. Three practical consequences:

1. **Exclusions grow forever.** The certificate example needed several more legitimate hosts added. Each new vendor CDN means another `NOT`. A rule with thirty exclusions is hard to review and easy to break.
2. **Exclusions can be abused.** If an attacker can put their content behind an excluded domain or path — a cloud service you trust, a folder you excluded — the rule cannot see them. Wildcards make this worse: `*.example-cdn.example` excludes every customer of that CDN, not just your vendor.
3. **Prefer narrowing positives.** Before adding a `NOT`, ask whether a positive condition would do the same job: "and the response was an executable", "and the destination is unranked", "and the source host is a server". Those reduce noise without carving a hole.

| Feature type | Example | Good for | Risk |
| --- | --- | --- | --- |
| Positive | `http.method = POST`, `mime = application/x-msdownload`, `log source = Sysmon` | Making the rule specific | Over-specifying (too many positives → misses variants) |
| Negative | `NOT host = "*.vendor.example"`, `NOT user = "svc_backup"` | Removing a known, well-understood legitimate case | Blind spots; growing lists; abuse by attackers |

## Metadata and pattern-based analytics { #metadata-patterns }

One step away from matching exact content is to look at **properties of the field** or at **the shape of its content**.

### Metadata analytics: measuring a field { #metadata }

A metadata analytic does not care what a field says; it calculates something about it and compares that to a threshold. Common ones:

- **Field count** — how many HTTP headers, how many parameters in a URI, how many recipients on an email.
- **Length** — URI length, DNS query length, command-line length, email subject length.
- **Age** — how many days since the domain was registered or first seen here.
- **Randomness** — entropy or "does this look like words" scores of a domain label or file name.

Each one forces a threshold, and there is no free lunch. Saltbush Freight tried a "very long URI" rule on a week of proxy logs that contained 5 known malicious requests with long encoded URIs (lengths 1,180 to 2,600 characters):

| Threshold (URI length >) | Alerts per day | Malicious requests caught (of 5) | Comment |
| --- | --- | --- | --- |
| 300 | 9,800 | 5 | Every analytics and ad-tracking URL fires |
| 1,000 | 410 | 5 | Still noisy: single-sign-on redirects, search pages |
| 2,000 | 22 | 2 | Quiet, but 3 of 5 missed |
| 4,000 | 1 | 0 | Silent and useless |

Lowering the threshold catches more of the bad (fewer false negatives) but floods you (more false positives); raising it does the reverse. The sweet spot here does not exist on length alone — which is the lesson from the previous section: combine the measurement with other features (unranked domain, POST method, first seen here) instead of searching for a perfect number.

### Pattern analytics: matching the shape { #patterns }

A pattern analytic does not look for one exact value; it looks for any value with a particular **structure**. This is one of the most powerful rule types in a SIEM, because malware authors change their infrastructure constantly but change their code much less often. If a malware family always builds its check-in URL the same way, a pattern for that structure catches every new domain and IP it uses until the authors rewrite that part of the code.

Compare:

```text
Exact match:   uri = "/gate.php?id=7f3a91c2&v=41"           -> catches one request
Pattern:       uri matches  ^/gate\.php\?id=[0-9a-f]{8}&v=\d{2}$   -> catches the whole family
```

The cost: patterns are hard to read, harder to read when someone else wrote them, and they can be too strict (one extra character breaks the match) or too loose (normal URLs fit the shape). That is why the next part spends time on reading and testing them.

## Regular expressions: the primer { #regex }

A **regular expression** (regex) is a tiny language for describing text patterns. SOCs use them in two places: **parsers** that cut unstructured log lines into fields, and **analytics** that match field contents. You do not need to be a regex wizard, but you must be able to read one line by line.

Characters and character classes:

| Symbol | Meaning | Example pattern | Example match |
| --- | --- | --- | --- |
| `a`, `7`, `-` | That literal character | `user-` | `user-` |
| `\w` | One "word" character: letter, digit or underscore | `user-\w\w\w` | `user-Az3` |
| `\d` | One digit 0–9 | `PO\d\d\d` | `PO450` |
| `\s` | One whitespace character: space, tab, line break | `one\stwo` | `one two` |
| `[abc]`, `[a-c]` | One character from the set / range | `srv-[A-C]` | `srv-B` |
| `[^abc]` | One character **not** in the set | `[^0-9]` | `x` |
| `.` | Any one character (except usually a newline) | `a.c` | `abc`, `a-c` |
| `\.`, `\?`, `\/` | A backslash makes a special character literal | `gate\.php` | `gate.php` |

Anchors (positions, not characters):

| Symbol | Meaning |
| --- | --- |
| `^` | Start of the string (or line) |
| `$` | End of the string (or line) |
| `\b` | Word boundary |

Quantifiers (how many times the thing before repeats):

| Symbol | Meaning |
| --- | --- |
| `*` | Zero or more |
| `+` | One or more |
| `?` | Zero or one (optional) |
| `{3}` | Exactly 3 |
| `{3,5}` | Between 3 and 5 |
| `{3,}` | 3 or more |

Grouping and alternation: `( ... )` groups pieces so a quantifier applies to the whole group; `a|b` means "a or b".

!!! note "[Correction] A comma inside brackets is a character"
    Cheat sheets sometimes write a set like `[a-c,e,g]` meaning "a, b, c, e or g". Inside square brackets there is no separator: the commas are **literal commas**, so that set also matches `,`. Write `[a-ceg]` instead. Small mistakes like this are exactly how parsers mis-split fields and analytics match more than intended.

### Pattern 1: an exploit-kit landing URI { #regex-1 }

Suppose a campaign's landing pages always have URIs like `/?b3Xk9QzL&dTqv7RwYp2=Nk4xQ1`: a slash, a question mark, eight random letters or digits, an ampersand, then a parameter name of 5–15 random characters followed by `=`. The pattern:

```text
^/\?\w{8}&\w{5,15}=
```

Token by token:

| Token | Meaning |
| --- | --- |
| `^` | Must start at the beginning of the URI (so `/search?...` cannot match) |
| `/` | A literal slash |
| `\?` | A literal question mark (an unescaped `?` would mean "optional") |
| `\w{8}` | Exactly eight word characters |
| `&` | A literal ampersand |
| `\w{5,15}` | Five to fifteen word characters |
| `=` | A literal equals sign (the end of the parameter name) |

Tested against six sample URIs (this is real `grep -P` output; `-n` prints the line number of each match):

```text
$ cat uris.txt
/?b3Xk9QzL&dTqv7RwYp2=Nk4xQ1
/?Vq8mT2aZ&pL0rWs=7
/?page=2&sort=asc
/?abc12345&q=
/search?b3Xk9QzL&dTqv7RwYp2=1
/?b3Xk9QzL&dTqv7RwYp2Lm9Kq0vZ3=1

$ grep -nP '^/\?\w{8}&\w{5,15}=' uris.txt
1:/?b3Xk9QzL&dTqv7RwYp2=Nk4xQ1
2:/?Vq8mT2aZ&pL0rWs=7
```

Why each line did or did not match:

1. Matches: 8 characters, `&`, 11 characters, `=`.
2. Matches: a different campaign URL with the same structure — this is the whole point of a pattern.
3. No: after `/?` comes `page=2` — `page` is only 4 characters before the `=`, so `\w{8}` fails.
4. No: `abc12345` is 8 characters, but the second part is just `q` (1 character, needs 5–15).
5. No: starts with `/search`, and `^/\?` demands `/?` right at the start.
6. No: the second part is 19 characters, more than 15. A small change by the authors would cause exactly this kind of **false negative** — a reason not to set ranges too tight.

### Pattern 2: a Host header that is a bare IP address { #regex-2 }

Normal web browsing uses names. A `Host` header that is just an IP address ("naked IP") is unusual and often worth noticing.

```text
^\d{1,3}(\.\d{1,3}){3}(:\d+)?$
```

| Token | Meaning |
| --- | --- |
| `^` | Start of the value |
| `\d{1,3}` | One to three digits (first octet) |
| `(\.\d{1,3}){3}` | A group — a literal dot then 1–3 digits — repeated exactly three times |
| `(:\d+)?` | Optionally, a colon and one or more digits (a port) |
| `$` | End of the value: nothing else allowed |

```text
$ cat hosts.txt
203.0.113.50
203.0.113.50:8080
www.shop.example
999.1.1.1
1.2.3

$ grep -nP '^\d{1,3}(\.\d{1,3}){3}(:\d+)?$' hosts.txt
1:203.0.113.50
2:203.0.113.50:8080
4:999.1.1.1
```

Lines 1 and 2 are the intended matches. Line 3 is a name. Line 5 has only three parts. But line 4, `999.1.1.1`, also matches even though it is not a valid IP address: the pattern checks the *shape* (digit groups and dots), not the *values*. For detection that is usually fine — no real Host header will contain 999 — but for a **parser** it is a reminder that regexes describe shape, not meaning.

### Pattern 3: a POST to a short number { #regex-3 }

Some stealers check in by posting to a path that is only a number, such as `/1294`. Normal sites rarely make users POST to that.

```text
^/\d{3,5}$
```

`^/` — starts with a slash; `\d{3,5}` — three to five digits; `$` — and nothing after them.

```text
$ grep -nP '^/\d{3,5}$' posts.txt
1:/1294
4:/12345
```

`/77` (only two digits), `/index.php` (not digits), `/123456` (six digits) and `/1294/` (a trailing slash) do not match. On its own this pattern would still hit some odd legitimate APIs, so in practice it is combined with `http.method = POST` and the naked-IP Host pattern above.

## Walk-through: drive-by download to information stealer { #walkthrough }

Now put it together on a realistic infection chain. This is an invented reconstruction of a very common pattern: a user browses a compromised site, gets redirected to an exploit kit, is exploited through the browser, receives an information stealer, and the stealer phones home. Here is the proxy view (Zeek-style HTTP fields, shortened; `#` marks the sequence):

```text
#  ts        method host                          uri                               referrer                          mime / status
1  10:14:02  GET    harbour-recipes.example       /blog/fish-curry                  (search engine)                   text/html 200
2  10:14:03  GET    harbour-recipes.example       /wp-content/js/stat.js            harbour-recipes.example           application/javascript 200
3  10:14:04  GET    203.0.113.50                  /?b3Xk9QzL&dTqv7RwYp2=Nk4xQ1      harbour-recipes.example           text/html 200
4  10:14:06  GET    203.0.113.50                  /?Vq8mT2aZ&pL0rWs=7&xa=Qm0        203.0.113.50                      application/x-shockwave-flash 200
5  10:14:09  GET    203.0.113.50                  /?Hk2Lp9Wq&Zx7cVb1nM=4            203.0.113.50                      application/x-msdownload 200
6  10:14:31  (DNS)  q7gate-relay.example          -> 198.51.100.66                  -                                 -
7  10:14:32  POST   198.51.100.66                 /1294                             -                                 text/plain 200  Server: Pro-Panel
8  10:14:33  GET    198.51.100.66                 /libs/sqlite3.dll                 -                                 application/octet-stream 200
9  10:14:35  POST   198.51.100.66                 /1294                             -                                 (upload 2.3 MB) 200
```

Reading it by attack stage:

- **Delivery** (rows 1–3). The user visits an ordinary-looking recipe blog. A script injected into the site (row 2) redirects the browser to the exploit kit's landing page on a naked IP (row 3). This is **T1189** (Drive-by Compromise).
- **Exploitation** (row 4). The landing page serves an exploit for a browser plug-in — here a Flash file — to the victim. Exploiting software on the client is **T1203** (Exploitation for Client Execution).
- **Installation** (row 5). If the exploit works, the kit sends an executable (`application/x-msdownload`) for the payload to run. Tool transfer is **T1105** (Ingress Tool Transfer).
- **Command and control** (rows 6–9). The stealer resolves its server through DNS (row 6), checks in with a POST to a numbered path (row 7), downloads helper libraries it needs to read browser databases (row 8), then uploads the stolen data (row 9). That covers **T1071.001** for web C2, **T1555.003** (Credentials from Web Browsers) for what it steals, and **T1041** (Exfiltration Over C2 Channel) for the upload.

Notice how much the indicators would help you here: the IPs and domains are throw-away, but the *shapes* of rows 3–5, 7 and 9 repeat for every victim of this kit and this stealer.

### Feature ranking: which attributes are worth a rule? { #feature-ranking }

Go through every attribute you can see and sort it into three bins.

| Bin | Attributes from the walk-through | Why |
| --- | --- | --- |
| **Normal** (useless alone) | `GET`/`POST`, HTTP/1.1, status `200`, `text/html` | Every website uses these; no separation at all |
| **Semi-unique** (useful in combination) | Rare TLDs for your organisation; Flash and executable MIME types; long URIs with many random parameters; `Host` is an IP not a name; unusual `Server: Pro-Panel` header | Unusual, but each has legitimate examples somewhere |
| **Potentially unique** (rule candidates) | URIs matching `^/\?\w{8}&\w{5,15}=`; POST to `^/\d{3,5}$` on a naked IP; a Flash download from a naked IP whose referrer is also a naked IP; a `Server: Pro-Panel` banner if research shows only this malware uses it | Strange combinations that normal browsing almost never produces |

A few of these deserve explanation. Long URIs with many parameters only become a usable feature if your pipeline splits the query string and **counts** the parameters — another enrichment. A naked-IP Host header is odd because almost every real site is reached by name, yet some IoT devices, internal tools and CDNs do it. The Flash-from-naked-IP-referred-by-naked-IP combination is extremely rare — and since browsers removed Flash entirely after its end of life at the end of 2020, *any* Flash download today is suspicious (see the 2026 view).

### Turning candidates into rules — and checking history first { #candidate-rules }

Two candidate rules, written as pseudo-logic:

```text
RULE ek_landing_uri
  source = proxy
  AND uri MATCHES ^/\?\w{8}&\w{5,15}=
  AND host MATCHES ^\d{1,3}(\.\d{1,3}){3}(:\d+)?$

RULE stealer_numeric_post
  source = proxy
  AND http.method = POST
  AND uri MATCHES ^/\d{3,5}$
  AND host MATCHES ^\d{1,3}(\.\d{1,3}){3}(:\d+)?$
```

Before turning them on, run each as a search over the last 30 days of proxy logs. Saltbush Freight's results:

| Candidate | Hits in 30 days | What they were | Decision |
| --- | --- | --- | --- |
| `ek_landing_uri` without the Host condition | 1,140 | Mostly a ticketing system using random 8-character session tokens | Too loose: add naked-IP Host |
| `ek_landing_uri` (as written) | 3 | All three were the incident above | Enable as an alert |
| `stealer_numeric_post` | 9 | 6 from a printer's status upload to a fixed internal IP, 3 from the incident | Exclude the one internal printer subnet by **source** (positive alternative: require an external destination) and enable |

The history check is what makes "potentially unique" into "unique enough". Without it you are guessing.

## Testing patterns before you trust them { #testing }

Writing a regex is the easy part; trusting one is harder. The method:

1. Collect **true-positive samples** (the bad lines you want to catch) and a large chunk of **normal logs** from your own environment.
2. Paste both into an interactive tester such as **regexr.com** or **regex101.com**. As you type the pattern, matches are highlighted live; hovering over a token explains it; a reference sidebar lists every symbol. regex101 also lets you pick the **flavour** (PCRE, Python, Go/RE2, JavaScript and others) and shows a step-by-step explanation.
3. Adjust until every true positive is highlighted and nothing in the normal logs is.
4. Then run it as a search over a few weeks of real data in the SIEM, as above, because the sample you pasted is never the whole world.

For quick checks you can do the same on the command line with `grep -P` (Perl-compatible) or `grep -E` (extended), as in the examples above.

!!! warning "[Caution] Regex flavours and what you paste into websites"
    - **Flavours differ.** Splunk's `rex` and `regex` commands use PCRE. Microsoft Sentinel's KQL `matches regex` uses Google's RE2, which has no back-references or look-arounds. Elasticsearch's `regexp` query uses Lucene syntax, which does **not** support shorthand classes like `\d`, `\w` or `\s` and is always anchored to the whole value — a pattern that works in a tester may silently match nothing there. Test in the flavour you deploy to.
    - **Performance.** Patterns with nested quantifiers such as `(\w+)+` can take exponentially long on some inputs (catastrophic backtracking) and slow a search or pipeline. Prefer simple, anchored patterns.
    - **Data handling.** Public regex websites run in your browser, but saved or shared patterns and pasted test data may be stored on their servers. Do not paste sensitive logs (internal names, user data) into a public site; use sanitised samples or an offline tester.

## Beyond matching and patterns: machine-learning analytics { #machine-learning }

Vendors love to talk about their machine-learning detection. Strip away the marketing and the core idea is exactly what this section has been about: **features and a boundary**.

1. **Get samples**, both good and bad (or, for anomaly detection, a lot of "normal").
2. **Clean the data and extract features** — the same counts, lengths, ages, ratios and categories as above, only many more of them.
3. **Find an algorithm that separates bad from good** using some combination of those features.

Common algorithms, in plain terms:

| Algorithm | Plain-language idea |
| --- | --- |
| **Logistic regression** | Weighs each feature, adds them up and squashes the total into a probability between 0 and 1 — like the points table from the enrichment page, but with the weights learned from data |
| **K-nearest neighbours** | "Show me the *k* most similar past examples; if most of them were bad, this one probably is" |
| **Decision tree** | A learned flowchart of yes/no questions on features ("URI length > 900? → domain age < 7 days? → …") |
| **Random forest** | Many slightly different decision trees vote; the majority wins. More robust than one tree |

A tiny example of what a learned decision tree for proxy events might look like:

```text
is_executable_download?
 ├─ no  -> benign (0.99)
 └─ yes -> domain_first_seen_org < 1 day?
            ├─ no  -> benign (0.93)
            └─ yes -> host_is_naked_ip?
                       ├─ yes -> malicious (0.91)
                       └─ no  -> domain_age_days < 30?
                                  ├─ yes -> malicious (0.72)
                                  └─ no  -> benign (0.81)
```

It is the same reasoning a good analyst does, just learned automatically from labelled examples. And the old trade-off does not disappear: in the grey area the model must still be tuned to lean towards more false positives (to reduce misses) or the other way. A probability of 0.72 only becomes an alert when somebody chooses the cut-off.

Machine learning has not replaced entry-level analysts, as was widely predicted; it has mostly shifted their work. Models are good at clearing large volumes of easy, repetitive decisions and at surfacing outliers, which leaves people more time for the interesting cases. The practical skill for an analyst is to ask of any ML alert: **which features drove this, and what is the normal explanation for them?**

## The 2026 view { #trends }

!!! success "[2026 Current] Still valid"
    The two rule families, "the list is the problem", the TIP-to-SIEM loop with incidents fed back, positive over negative features, metadata thresholds as a sensitivity choice, structure-based regex analytics, feature ranking followed by a history check, and testing patterns against both good and bad samples are all fundamental and unchanged. regexr.com and regex101.com are both still active, and MISP is still the most widely used open-source TIP. The ATT&CK IDs used here — **T1189**, **T1203**, **T1105**, **T1071.001**, **T1555.003** and **T1041** — are current. Information stealers remain one of the most common initial payloads; the stealer family behind this kind of chain was still being actively developed in 2025 with a rewritten version.

!!! info "[Changed] What has changed"
    - **Exploit kits have largely faded.** Browser plug-ins were their favourite target, and Flash reached end of life on 31 December 2020 and was removed from browsers. Drive-by compromise still happens, but today's delivery is dominated by fake updates and "fix this error" lures that trick users into running commands, malvertising for fake software downloads, and phishing — the user, not a plug-in, is exploited. The feature-ranking method is exactly the same; the features differ.
    - **Intel matching is built in.** Most SIEM/XDR platforms now ship threat-intel matching against STIX/TAXII feeds out of the box, with indicator ageing and confidence scores; the loop on this page is often configuration rather than custom work.
    - **Machine learning is everywhere, and so are language models.** UEBA and anomaly scoring are standard features, and AI assistants now help write and explain regexes, queries and detection rules. They are useful for drafting, but generated patterns must be tested exactly as described here: they are often too broad, too narrow or in the wrong flavour.
    - **More of the signal is encrypted.** URIs, headers and user-agents are only visible where TLS is inspected (proxies, secure web gateways) or on the endpoint; much of the HTTP feature ranking now happens in EDR network telemetry or proxy logs rather than network sensors.

!!! warning "[Caution] What is wrong or risky to do the old way"
    - **Don't alert on a sensitive feed as stand-alone truth.** Use broad "maybe bad" lists as enrichment or low-severity signals, and track precision per feed.
    - **Don't keep indicators forever.** Without expiry, IP and domain lists become noise generators and occasionally accuse innocent re-registrations.
    - **Don't build tuning out of long `NOT` lists or broad wildcards.** Each exclusion is a blind spot; prefer positive narrowing conditions.
    - **Don't deploy a regex tested only on the bad sample, or tested in a different flavour.** Search your own history first.
    - **Don't trust "AI-powered" detections you cannot question.** Ask which features drove an alert and what threshold was chosen.

## Practice questions { #quiz }

### Question 1

Your SIEM matches DNS queries against a commercial feed and produces about 900 alerts a day, almost all of which analysts close as false positives. A colleague wants to "fix the rule logic". What would you check instead, and how would you redesign the use of this feed?

??? success "Answer and explanation"
    For a list-matching rule the logic is almost never the issue — "is this value on the list?" is trivial. The problem is **the list**: what philosophy its builder used (everything ever seen near something bad, or only confirmed items), how old its entries are, and whether it contains shared infrastructure such as CDN or cloud addresses.

    Check: which indicators produce most hits (often a few shared IPs), the age and expiry of indicators, the feed's confidence scores, and the precision per feed (true positives ÷ hits). Redesign: use the sensitive feed as **enrichment or a low-severity notable**, not a stand-alone alert; raise severity only when it combines with other features (new domain, single internal client, executable download) or with a high-confidence feed or your own incident list; add expiry so stale indicators drop out; and keep the TIP loop feeding confirmed indicators from your own cases back in.

### Question 2

Explain token by token what `^/\?\w{8}&\w{5,15}=` matches. Then give one URI that it matches, one that it does not match because of the anchor, and one malicious variant it would miss.

??? success "Answer and explanation"
    `^` — start of the URI; `/` — a literal slash; `\?` — a literal question mark (escaped, because a bare `?` means "optional"); `\w{8}` — exactly eight letters, digits or underscores; `&` — a literal ampersand; `\w{5,15}` — five to fifteen word characters; `=` — a literal equals sign.

    Matches: `/?Vq8mT2aZ&pL0rWs=7`. Fails because of the anchor: `/search?b3Xk9QzL&dTqv7RwYp2=1` — it does not begin with `/?`. Missed variant: `/?b3Xk9QzL&dTqv7RwYp2Lm9Kq0vZ3=1` — the second part is 19 characters, longer than the 15 allowed; or a variant with a nine-character first part, or one using `-` (not a `\w` character). Before deploying you should test the pattern against both known-bad samples and weeks of normal logs, in the regex flavour your SIEM uses.

### Question 3

A proxy rule `user_agent = "Microsoft-CryptoAPI/10.0" AND NOT host = "*.microsoft.com"` still fires 40 times a day on legitimate certificate hosts. Another analyst proposes adding ten more `NOT host = ...` lines and `NOT host = "*.cloudfront-style-cdn.example"`. What are the risks, and what positive features could you add instead?

??? success "Answer and explanation"
    Each negative feature is a blind spot. Ten more exclusions make the rule harder to review and easier to break, and a wildcard exclusion for a big CDN or cloud domain is especially dangerous: anyone can host content on that CDN, so an attacker who copies the user-agent and uses that CDN becomes invisible. The set of "things that are not there" is infinite, so negative-feature tuning never really ends.

    Better: add **positive** conditions that legitimate certificate fetches never meet but malware traffic often does — for example `http.method = POST` (revocation checks are GETs), a response MIME type that is an executable or archive, a destination domain that is unranked or first seen in your organisation, or a destination that is a naked IP. If exclusions are still needed, keep them **exact** (specific hostnames, not wildcards), document why each exists, and review them periodically.

## Related { #related }

- [Detection Fidelity & Enrichment](../detection-fidelity/index.md) — the section before: why features and enrichment come first
- [Log Enrichment](../detection-fidelity/log-enrichment.md) — the points-based combination and entropy used above
- [Exploit Kits in Practice](../http-analysis/exploit-kits-practice.md) · [Files, Frequency and Naked IPs](../http-analysis/files-frequency-naked-ip.md)
- [User-Agents and Cookies](../http-analysis/user-agents-cookies.md)
- [Evil HTTP and Reputation](../http-analysis/evil-http-and-reputation.md)
- [Domain Signals](../dns/domain-signals.md)
- [Log Formats and Structure](../log-pipeline/formats-structure.md) — where regex parsers live
- [Threat Intelligence](../../../threat-intel/index.md)
