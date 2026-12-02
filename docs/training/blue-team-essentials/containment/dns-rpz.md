---
title: "Application-Protocol Blocks and DNS Firewalls — What You Can Block in DNS, SMTP and HTTP, Response Policy Zones for Bad Domains, Bad IPs and Bad Nameservers, and Dynamic DNS"
tags:
  - training
  - blue-team
  - soc
  - incident-response
  - containment
  - dns
---

# Application-Protocol Blocks and DNS Firewalls — What You Can Block in DNS, SMTP and HTTP, Response Policy Zones for Bad Domains, Bad IPs and Bad Nameservers, and Dynamic DNS { #dns-rpz }

!!! abstract "What this page covers"
    The previous pages blocked by address (Layer 3) and by port (Layer 4). This page climbs to the **application layer**, where you block by the *content* of a protocol: a name in a DNS query, a sender in an email, a URL or a certificate in a web request. It starts with the **map of handles** each protocol gives you — DNS (query, response, nameserver), SMTP (sending IP and domain, From address, subject, attachment name, hash and extension) and HTTP(S) (domain and IP, port, protocol, TLS details and certificate, connection fingerprint, User-Agent, MIME type, Referer, reputation and category) — and why attacker tricks such as **domain generation algorithms** and **fast flux** make some of those handles slippery. Then the main tool of the page: the **response policy zone (RPZ)**, or "DNS firewall" — a way of making your own resolver deliberately give a different answer for things you have decided are bad. It covers the three situations RPZ handles (a **known bad domain**, a **known bad IP** inside answers, and a **known bad nameserver**), the actions it can take (NXDOMAIN, empty answer, drop, redirect to a sinkhole, pass through), a complete BIND policy zone and configuration explained line by line, the strange-looking reversed IP encoding, testing with `dig` and what the output looks like before and after, the RPZ log line read field by field, Unbound and Windows DNS equivalents, and what the client's own logs (Sysmon event 22) show. Then **dynamic DNS** hostnames: why attackers love them, why almost no business needs them, and how to block or warn on them wholesale. A worked incident layers all three triggers against a loader with three hosting IPs, extra staging domains and a domain generation algorithm. The 2026 view covers protective DNS services (including government ones), encrypted DNS and encrypted client hello as bypasses, cloud and EDR DNS filtering, and the traps that make an RPZ block silently fail or break good sites.

!!! note "Labels"
    **[Supplement]** = practical material you need to know, **[Correction]** = a commonly repeated claim that is wrong or outdated, **[Changed]**/**[Caution]** = what has changed recently and what is risky to do the old way. The organisation (Saltbush Freight), hostnames, usernames, case numbers, domains (all under `.example`), IPs, counts and all timings are invented for illustration (documentation and private IPs). DNS server examples use BIND 9 syntax unless stated otherwise. Public tools, standards, services and reports are named only to describe what they do.

## The 8 key points { #key-points }

1. **Application-layer blocks** act on the *content* of a protocol, not just addresses and ports. Each protocol gives you its own handles: DNS (query name, answer, nameserver), SMTP (sending IP and domain, From, subject, attachment) and HTTP(S) (domain, URL, TLS details, certificate, fingerprint, User-Agent, MIME type, Referer, category).
2. Some handles are **slippery**. A **domain generation algorithm** (DGA, **T1568.002**) makes a name block go stale in hours; **fast flux** (**T1568.001**) makes an IP block go stale in minutes. Pick the handle the attacker finds most expensive to change — and layer more than one.
3. A **response policy zone (RPZ)** — a "DNS firewall" — makes *your own* resolver deliberately answer differently for names, IPs or nameservers you've listed. It "lies" to the client on purpose, so the connection never starts or goes somewhere safe.
4. The **domain trigger** (QNAME) blocks a known bad name **whatever IPs it uses** — one rule instead of chasing three hosting addresses. With the right setting it can answer without ever talking to the attacker's nameserver.
5. The **IP trigger** (response IP) blocks **every name whose answer contains** a known bad IP, including names you haven't discovered yet. It has to see the real answer first, so the DNS lookup itself still happens — and on shared hosting or a CDN it can hit innocent sites.
6. The **nameserver trigger** (NSDNAME/NSIP) blocks **every name served by** a known bad nameserver — the strongest answer to DGA domains that all sit behind the attacker's own DNS servers.
7. Choose the action deliberately: **NXDOMAIN** (name "doesn't exist"), **NODATA**, **drop**, a fixed address such as `0.0.0.0`, or a redirect to an internal **sinkhole** that logs who tried — and always log the rewrites. Test with `dig` before and after.
8. **Dynamic DNS** hostnames are free, anonymous and change in seconds — great for home routers, great for command and control. Almost no business relies on them, so a wildcard block (or a "warn and continue" page on the proxy) for their parent domains is cheap, wide protection.

## Why this matters in a SOC { #why }

DNS is the step nearly every piece of malware takes before anything else: before it can phone home, it has to turn a name into an address, and in most organisations it asks **your** resolver to do that. That makes the resolver one of the few places where a single change protects every device that uses it — workstations, servers, printers, the unmanaged lab box nobody can put an agent on — and it acts at the very start of the connection, before a single byte reaches the attacker's server. A firewall rule for an IP is a door you lock; an RPZ rule is a phone book that refuses to print the number in the first place.

It's also the right *level* of block more often than people think. Attackers change IPs cheaply and constantly; a domain they've registered, aged and wired into their malware is more expensive to throw away. Blocking the name — or, better, everything behind their nameserver — climbs the "pain" scale for them. And because the resolver logs each rewrite, the block doubles as a detector: every device that later tries the blocked name shows up in your logs as a lead for scoping.

## Blocking by application protocol { #app-protocol }

Layer 3 and 4 blocks are easy to put in — any firewall can do them — but they're blunt: an IP or port is shared by good and bad traffic alike. Higher up the stack the handles get sharper, but you need a device that *understands* the protocol to use them. Think of it as the difference between refusing all post from one street (Layer 3) and having a mail room that opens envelopes and refuses only letters with a particular letterhead (application layer).

Here's the map of handles worth knowing for each of the three protocols a SOC blocks most often. For each one, ask yourself the same thing you asked when *hunting*: "which field did I use to find this evil?" — that's usually the field you can block on too.

| Protocol | Handle | Typical device that can block on it | How slippery for the attacker |
| --- | --- | --- | --- |
| DNS | **Query name** (the domain asked for) | Resolver with RPZ, protective DNS service, DNS-aware firewall | Medium — cheap new names, but each must be registered and wired in |
| DNS | **Response** (the IPs in the answer) | Resolver with RPZ IP triggers | Low effort for the attacker to move IPs; fast flux changes them by the minute |
| DNS | **Nameserver** (who is authoritative for the name) | Resolver with RPZ NSDNAME/NSIP triggers | Higher — attackers often reuse their own DNS servers for many domains |
| SMTP | **Source IP / sending domain** | Mail gateway, cloud mail filtering | Low — botnets send from thousands of IPs |
| SMTP | **From address**, **subject** | Mail gateway transport rules | Low–medium — easily varied per wave |
| SMTP | **Attachment name, hash, extension** | Mail gateway, attachment filtering | Hash: trivially changed. Extension and file type: much stickier |
| HTTP(S) | **Domain / IP**, **port**, **protocol** | Proxy, NGFW, IPS | As DNS and Layer 3/4 |
| HTTP(S) | **TLS details and certificate** (SNI, issuer, self-signed, validity) | NGFW, proxy, IPS | Medium — certificates are cheap but often reused |
| HTTP(S) | **Connection fingerprint** (TLS client fingerprints such as JA3/JA4) | NGFW, IPS, some proxies | Higher — tied to the malware's code, not its infrastructure |
| HTTP(S) | **User-Agent, MIME type, Referer**, URL pattern | Proxy, NGFW, WAF | Varies — a hard-coded odd User-Agent is a gift |
| HTTP(S) | **Reputation / category** ("newly registered", "dynamic DNS", "malware") | Proxy, NGFW, protective DNS | Attacker has to wait out the "new" period or buy aged domains |

Email and web blocking get their own page next; this page goes deep on DNS.

### Why some DNS handles slip through your fingers { #slippery }

Two attacker techniques explain why "just block the domain" or "just block the IP" isn't always the end of the story.

A **domain generation algorithm** (DGA, ATT&CK **T1568.002**) is code inside the malware that computes a list of domain names from something both sides know — usually today's date and a secret seed. Every day the malware tries, say, 500 freshly computed names; the attacker only has to register one or two of them. Your block on yesterday's name does nothing today. A made-up example of what a day's queries might look like from an infected host:

```text
qkzv7m2hxa.example       NXDOMAIN
r0bt9pwe1l.example       NXDOMAIN
hy3nqd8fzu.example       NXDOMAIN
...
w8c2kd0mrq.example       NOERROR  198.51.100.77   <- the one the attacker registered today
```

**Fast flux** (ATT&CK **T1568.001**) is the mirror image: the *name* stays the same, but the IPs behind it change every few minutes, rotating through a large pool of compromised machines. Very short TTLs on the answers make clients ask again constantly. An IP block lasts until the next rotation.

So which handle survives both? Both tricks still need **somewhere to serve the DNS answers**. DGA names the attacker registers are typically delegated to nameservers they control, and fast-flux names need a nameserver that hands out the rotating IPs. That's why the **nameserver** handle (and, in practice, *layering* name, IP and nameserver blocks) matters, as you'll see below.

## Response policy zones — the DNS firewall { #rpz }

A **response policy zone** is a special DNS zone, loaded into your recursive resolver, that contains **rules instead of ordinary records**. Before (or after) the resolver looks something up for a client, it checks whether the question or the answer matches a rule in the policy zone. If it does, the resolver **rewrites the answer** — it deliberately tells the client something other than the truth — and logs that it did so.

The analogy: your resolver is the company switchboard operator. Normally, when an employee asks for a number, the operator looks it up and reads it out. An RPZ is a sticky note on the operator's desk that says "if anyone asks for *this* company, say the number doesn't exist" or "...put them through to security instead". The employee's phone never dials the bad number.

The technical reality:

- The format is an open convention (originally from ISC, documented as an internet draft) and is supported by the major open-source resolvers — BIND, Unbound, PowerDNS Recursor and Knot Resolver — plus many commercial "DNS firewall" and protective DNS products.
- The rules are written as DNS records in a zone, so they can be **transferred** from one server to another like any zone. That's how commercial threat feeds deliver RPZ data: your resolver is a secondary for their policy zone, and updates arrive automatically.
- The resolver must be the one your clients actually use. Note in the diagrams and examples that the "DNS server" is **your internal resolver**, not the attacker's nameserver — you can't change what the attacker's server says, only what *yours* tells your clients.

There are three situations RPZ is built for, each with its own kind of trigger:

| Situation | RPZ trigger | Matches on | Needs the real answer first? |
| --- | --- | --- | --- |
| You know a **bad domain** | **QNAME** | The name in the question | No (if configured not to wait — see below) |
| You know a **bad IP** but not all the names using it | **Response IP** (`rpz-ip`) | An IP in the answer's A/AAAA records | Yes — must resolve to see the IP |
| You know a **bad nameserver** behind many domains | **NSDNAME** / **NSIP** (`rpz-nsdname`, `rpz-nsip`) | The name or IP of the authoritative nameserver | Yes — must find the delegation |

(There's also a **client IP** trigger, `rpz-client-ip`, that applies rules only to certain clients — useful for, say, a stricter policy on a quarantine subnet.)

### Situation 1 — a known bad domain { #rpz-domain }

The SOC has found an infected laptop talking to `update.cdn-sync.example`. Looking at passive DNS, the name resolves to **three** IPs — `198.51.100.21`, `198.51.100.22` and `198.51.100.23` — which attackers often do for redundancy. You could write three firewall rules and hope they don't add a fourth. Or you can write **one** RPZ rule that says "whenever anyone asks for `update.cdn-sync.example`, don't look it up; answer that it doesn't exist". It doesn't matter which IPs the attacker uses, today or tomorrow.

Because a QNAME rule only needs the **question**, the resolver can, in principle, answer without contacting anything outside. Whether it actually does is a setting you need to know about (`qname-wait-recurse`, below).

### Situation 2 — a known bad IP { #rpz-ip }

Now the opposite case. Two infected hosts were seen talking to `evil-one.example` and `evil-two.example`. You suspect there are more names you haven't found yet, but you *do* know that both names resolved to `203.0.113.66`. An IP trigger says: "whatever name someone looks up, if the answer would contain `203.0.113.66`, don't give it to them." You've now blocked names you've never seen.

The catch: to know what the answer contains, the resolver has to **actually resolve the name**. The DNS traffic to the attacker's infrastructure still happens — only the answer to your client is replaced. That matters if the attacker watches their DNS logs (they'll see your resolver asking), and it's why a firewall block on the same IP is a sensible companion.

!!! warning "[Caution] Shared IPs"
    An IP trigger blocks *every* name that resolves to that IP. If `203.0.113.66` is a dedicated attacker server, perfect. If it's a shared hosting box, a CDN edge or a cloud load balancer, you've just blocked hundreds of unrelated sites. Check passive DNS for how many names point at the IP — and how many of your users visited any of them — before you add it.

### Situation 3 — a known bad nameserver { #rpz-ns }

Suppose the DGA names from earlier are all delegated to `ns1.flux-host.example` and `ns2.flux-host.example`. An **NSDNAME** trigger says: "if the name being resolved is served by `ns1.flux-host.example`, rewrite the answer." Every DGA domain the attacker registers and points at their own DNS servers is blocked the day it goes live, without you knowing its name. **NSIP** does the same by the nameserver's IP address.

The same shared-infrastructure warning applies, more strongly: never put a large registrar's or DNS host's nameservers into an NSDNAME rule, or you'll block a meaningful slice of the internet.

### What the resolver can answer instead — the actions { #rpz-actions }

The "lie" itself is chosen per rule. In the zone file, the action is written as the *right-hand side* of the record:

| Action | Written as | What the client gets | When to use it |
| --- | --- | --- | --- |
| **NXDOMAIN** | `CNAME .` | "This name doesn't exist" | The default for known-bad names; clean and fast to fail |
| **NODATA** | `CNAME *.` | "The name exists but has no record of that type" | Rarely; some software retries less on NODATA |
| **Drop** | `CNAME rpz-drop.` | No answer at all — the client times out | Slows down malware loops; can also slow down users' apps |
| **Local data** | `A 0.0.0.0` (or any record) | A fixed answer you choose | `0.0.0.0` makes connections fail immediately on most systems |
| **Redirect (walled garden)** | `CNAME sinkhole.saltbush.example.` | The address of *your* sinkhole server | When you want to see who tried, and with what (Host header, URL, User-Agent) |
| **Pass through** | `CNAME rpz-passthru.` | The real answer, unchanged (but logged) | Exceptions — for example, one approved device |
| **TCP-only** | `CNAME rpz-tcp-only.` | A truncated reply forcing a retry over TCP | Niche; mostly against spoofed-source floods |

The redirect deserves a word. If clients get NXDOMAIN, the RPZ log tells you **which client asked**, but nothing more. If they're redirected to an internal **sinkhole** web server, the malware actually connects to you, and your sinkhole logs show the **full URL, Host header and User-Agent** — often enough to tell which malware family it is. The trade-off is that you're now running a server that malware talks to, so keep it simple, isolated and logging-only.

### A complete policy zone, line by line { #zone-file }

Here's a small policy zone for Saltbush Freight, combining all three triggers plus a dynamic DNS rule and an exception. Comments start with `;`.

```text
$TTL 300
@   IN SOA  localhost. dns-admin.saltbush.example. (
            2026120203 ; serial - bump on every change
            3600       ; refresh
            600        ; retry
            86400      ; expire
            300 )      ; negative-cache TTL
    IN NS   localhost.

; IR-4733 known bad C2 name and everything under it -> NXDOMAIN
update.cdn-sync.example              CNAME .
*.update.cdn-sync.example            CNAME .

; IR-4733 credential-phishing page -> internal sinkhole (walled garden)
login.portal-verify.example          CNAME sinkhole.saltbush.example.

; IR-4733 any answer containing 203.0.113.66 -> NXDOMAIN
32.66.113.0.203.rpz-ip               CNAME .

; IR-4733 any name served by the attacker's nameserver -> NXDOMAIN
ns1.flux-host.example.rpz-nsdname    CNAME .
ns2.flux-host.example.rpz-nsdname    CNAME .

; POL-017 dynamic DNS parent domain -> walled garden with warning page
dyn-home.example                     CNAME sinkhole.saltbush.example.
*.dyn-home.example                   CNAME sinkhole.saltbush.example.

; POL-017 exception: the approved branch-office NAS
nas-albury.dyn-home.example          CNAME rpz-passthru.
```

Line by line:

- `$TTL 300` — the default time-to-live of the records in this zone (5 minutes). It governs how long a client may cache the *rewritten* answer, so a short value makes it quicker to undo a mistake.
- The `SOA` record — every zone needs one. The **serial** is the important part: secondary servers (and your reload) only pick up changes if it increases. A date-based serial (`YYYYMMDDnn`) makes that easy. `localhost.` as the primary nameserver is a common convention for a zone that's never queried directly.
- `IN NS localhost.` — a zone must have an NS record; again a placeholder.
- `update.cdn-sync.example CNAME .` — a **QNAME** rule. The owner name is the bad domain (written *relative to the zone*, so the resolver reads it as `update.cdn-sync.example.rpz.saltbush.example` internally, and matches it against the question). `CNAME .` means NXDOMAIN.
- `*.update.cdn-sync.example CNAME .` — the wildcard catches every **subdomain** (`a.update.cdn-sync.example`, `x.y.update...`). A wildcard **does not** match the parent name itself, which is why both lines are there.
- `login.portal-verify.example CNAME sinkhole.saltbush.example.` — a redirect. Note the trailing dot: the target is a full name outside the policy zone, resolved normally.
- `32.66.113.0.203.rpz-ip CNAME .` — a **response IP** rule. The encoding looks odd: first the **prefix length** (`32` = a single address), then the address **octets reversed** (`66.113.0.203` for `203.0.113.66`), then the label `rpz-ip`. A whole /24 would be `24.0.113.0.203.rpz-ip`. IPv6 is written the same way in reversed 16-bit groups, with `zz` standing for the `::` run of zeros.
- `ns1.flux-host.example.rpz-nsdname CNAME .` — a **nameserver name** rule: any name whose authoritative nameserver is `ns1.flux-host.example` gets NXDOMAIN.
- The two `dyn-home.example` lines — a policy-driven rule (not an incident) sending a whole dynamic DNS parent domain and all its subdomains to the sinkhole, which shows a warning page (see below).
- `nas-albury.dyn-home.example CNAME rpz-passthru.` — the **exception**. More specific names win over wildcards, so this one approved device keeps resolving normally, and every lookup is still logged.

Naming each block with a case or policy number in the comment is the DNS equivalent of naming firewall rules after the case: it lets you find, audit and remove your own rules later.

### Loading it into the resolver { #named-conf }

On BIND, the policy zone is loaded like any zone and then named in a `response-policy` statement:

```text
options {
    // ... existing recursive-resolver options ...
    response-policy {
        zone "rpz.saltbush.example" log yes;
    } qname-wait-recurse no;
};

zone "rpz.saltbush.example" {
    type primary;
    file "/etc/bind/db.rpz.saltbush.example";
    allow-query { none; };
};

logging {
    channel rpz_log {
        file "/var/log/named/rpz.log" versions 5 size 50m;
        print-time yes;
        severity info;
    };
    category rpz { rpz_log; };
};
```

- `response-policy { zone "..." log yes; }` — tells the resolver to apply the rules in that zone, and to log every rewrite. You can list several policy zones (for example your own first, then a vendor feed); they are checked **in order** and the first match wins, so your local exceptions should sit in the first zone.
- `qname-wait-recurse no` — **[Supplement]** this one matters. By default, BIND still **resolves the real name** before applying a QNAME rule, so that a missing or failing real answer looks the same as normal and RPZ isn't revealed. The side-effect is that the attacker's nameserver still sees your resolver ask for their domain. Setting it to `no` lets BIND answer QNAME (and client-IP) rules **straight away**, without the outside lookup. IP and nameserver triggers still need to resolve, by their nature.
- `zone "rpz.saltbush.example" { type primary; ... }` — loads the file. `type primary` is the current spelling (older configs say `type master`). For a vendor feed you'd use `type secondary` and a `primaries { ... };` list instead.
- `allow-query { none; };` — nobody needs to query the policy zone directly; this stops people from listing your blocks.
- The `logging` block sends the `rpz` category to its own file, so rewrites are easy to ship to the SIEM.

Then bump the serial and reload just that zone:

```console
$ sudo rndc reload rpz.saltbush.example
zone reload queued
```

### Testing with dig — before and after { #dig-test }

Always test from a machine that uses the resolver (`10.10.0.53` here). Before the rule:

```console
$ dig @10.10.0.53 update.cdn-sync.example A +noall +comments +answer
;; Got answer:
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 18822
;; flags: qr rd ra; QUERY: 1, ANSWER: 3, AUTHORITY: 0, ADDITIONAL: 1

;; ANSWER SECTION:
update.cdn-sync.example. 60   IN  A   198.51.100.21
update.cdn-sync.example. 60   IN  A   198.51.100.22
update.cdn-sync.example. 60   IN  A   198.51.100.23
```

`status: NOERROR` and three A records — the real answer. The 60-second TTL is a hint the attacker expects to change IPs.

After the rule and reload:

```console
$ dig @10.10.0.53 update.cdn-sync.example A +noall +comments +additional
;; Got answer:
;; ->>HEADER<<- opcode: QUERY, status: NXDOMAIN, id: 40517
;; flags: qr rd ra; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 2

;; ADDITIONAL SECTION:
rpz.saltbush.example.   300  IN  SOA  localhost. dns-admin.saltbush.example. 2026120203 3600 600 86400 300
```

Reading it: `status: NXDOMAIN` and `ANSWER: 0` — the client is told the name doesn't exist. The giveaway that it's *your* policy and not the real internet is the **SOA of the policy zone** in the additional section (BIND adds it to rewritten answers; the second additional record is the EDNS OPT pseudo-record, which `dig` shows separately). Seeing `rpz.saltbush.example` there is your proof the rule fired. Check a known-good name too, to make sure you haven't broken anything, and test one of the redirected names to confirm it returns the sinkhole's address.

### Reading the RPZ log { #rpz-log }

Each rewrite produces a line like this (shown on two lines for width):

```text
02-Dec-2026 10:14:07.312 rpz: info: client @0x7f3a1c0a2168 10.20.30.41#51544 (update.cdn-sync.example):
  rpz QNAME NXDOMAIN rewrite update.cdn-sync.example/A/IN via update.cdn-sync.example.rpz.saltbush.example
```

Field by field:

| Part | Meaning |
| --- | --- |
| `02-Dec-2026 10:14:07.312` | When the rewrite happened (resolver's clock — make sure it's in sync) |
| `rpz: info:` | Log category and severity |
| `client @0x7f3a1c0a2168` | An internal memory reference for the client object — ignore it |
| `10.20.30.41#51544` | **Who asked**: the client's IP and source port. This is your scoping lead |
| `(update.cdn-sync.example)` | The name in the question |
| `rpz QNAME` | Which **trigger** matched — `QNAME`, `IP`, `NSDNAME`, `NSIP` or `CLIENTIP` |
| `NXDOMAIN rewrite` | Which **action** was applied |
| `update.cdn-sync.example/A/IN` | Name, record type (A) and class |
| `via update.cdn-sync.example.rpz.saltbush.example` | **Which rule** in which policy zone matched — useful when you run several zones |

!!! warning "[Caution] Whose IP is in the log?"
    The RPZ log shows the IP of whoever sent the query **to this server**. If workstations ask a domain controller, and the domain controller forwards to the RPZ resolver, every line will say the domain controller's IP — and you've lost the trail to the real client. Either apply RPZ on the first-hop resolver the clients use, or make sure the first hop logs its queries too (for example, DNS analytical logging on Windows DNS servers) so you can join them by time and name.

### What the client sees { #client-view }

On a Windows client with Sysmon, the blocked lookup shows up as **event 22 (DNSEvent — DNS query)**. Sysmon event 22 records a DNS lookup made through the Windows DNS client: which process asked, for what name, and what came back. Attackers care about it because it ties a **name** to a **process** — exactly the link you need to find which program on the laptop is the malware.

```text
EventID:       22
UtcTime:       2026-12-02 10:14:07.318
ProcessId:     6612
QueryName:     update.cdn-sync.example
QueryStatus:   9003
QueryResults:  -
Image:         C:\Users\m.okafor\AppData\Roaming\SyncHelper\synchelper.exe
User:          SALTBUSH\m.okafor
```

`QueryStatus: 9003` is the Windows code for "name does not exist" (the NXDOMAIN from your RPZ); a successful lookup is `0`. `QueryResults: -` — no addresses came back. `Image` names the program that asked: a binary in a user's roaming profile, not a browser. One event, three facts: the block worked, which host is still infected, and which file to collect.

## Dynamic DNS sites { #dynamic-dns }

**Dynamic DNS** services give anyone a hostname under their domain — something like `myhouse.dyn-home.example` — that points at whatever IP the user's home connection happens to have. A small client on the router updates the record whenever the IP changes. It's a legitimately handy service: you can reach your home NAS or camera without knowing your current IP.

From an attacker's point of view the same features read like a wish list:

- **Free** — no domain to buy.
- **No personal information** — no registration record that leads back to anyone.
- **Instantly changeable** — point the name at a new server in seconds, with short TTLs.
- **Borrowed reputation** — the parent domain is old and well known, so naive "new domain" checks don't fire.

That makes dynamic DNS hostnames a staple of command-and-control and phishing infrastructure. (ATT&CK has no sub-technique just for this; it usually appears under adversary infrastructure such as **T1583.001** (domains) and dynamic resolution, **T1568**.)

The good news is the flip side: **almost no business-critical site is hosted on a dynamic DNS name.** That makes a **parent-domain wildcard block** one of the best-value DNS rules you can write — the two `dyn-home.example` lines in the zone above. One rule per provider domain removes a whole class of attacker infrastructure, with very little business impact.

Before turning it on, do the same homework as any block:

1. **Historical check.** Search 30 days of DNS logs for queries under each dynamic DNS parent domain. Expect a handful of hits: an engineer's home lab, a vendor's remote-support box, a branch office NAS.
2. **Exceptions first.** Add the approved ones as `rpz-passthru` entries (logged, but allowed) *before* the block goes in.
3. **Choose block or warn.** If an outright block makes stakeholders nervous, use the walled-garden redirect, or do it on the **web proxy** instead: a **splash page** ("This site uses a dynamic DNS service often used by attackers. Continue only if you know why you need it.") with a *continue* button. Users who really need it click through and are logged; malware, which doesn't click buttons, fails.
4. **Keep the provider list current.** There are many dynamic DNS providers and they add domains over time; many protective DNS and proxy products maintain a "dynamic DNS" category for you.

## A worked incident — three triggers, one loader { #worked-example }

**Situation.** Wednesday 09:50 UTC. EDR on Saltbush laptop `FIN-LT-0442` flags `synchelper.exe` in a user's roaming profile, delivered by a phishing link (**T1566.002**) and run by the user (**T1204.002**). Reverse engineering in the sandbox shows three things:

- It beacons over HTTPS (**T1071.001**) to `update.cdn-sync.example`, which currently resolves to `198.51.100.21`, `.22` and `.23`.
- It downloads stage two from `cdn-a.files-relay.example` and `cdn-b.files-relay.example`, both resolving to `203.0.113.66`. Passive DNS shows **14 other names** pointing at that IP in the last two weeks, all with the same certificate.
- If the C2 name fails, it falls back to a **DGA** (**T1568.002**) producing 200 names a day. The few that resolve are all delegated to `ns1.flux-host.example` / `ns2.flux-host.example`.

**Historical checks (09:58).** DNS logs for 30 days: `update.cdn-sync.example` — only `FIN-LT-0442` and **`FIN-LT-0519`** (a second infected host). `203.0.113.66` — the 16 names are all attacker-owned; no other site shares the IP. `flux-host.example` nameservers — serve only those DGA names. No business use of any of it. Safe to block at all three levels.

**Plan:**

| Time (UTC) | Action | Why |
| --- | --- | --- |
| 10:02 | EDR isolation of `FIN-LT-0442` and `FIN-LT-0519` | The known victims, wherever they are |
| 10:06 | RPZ: QNAME rules for `update.cdn-sync.example` (+ wildcard) | Kills the C2 name, whichever IPs it moves to |
| 10:06 | RPZ: IP rule `32.66.113.0.203.rpz-ip` | Kills the 16 known staging names *and* any new ones on that IP |
| 10:06 | RPZ: NSDNAME rules for both `flux-host.example` nameservers | Kills the DGA fallback, including names not yet generated |
| 10:07 | Firewall: deny any → `198.51.100.21-23` and `203.0.113.66`, logged | Covers hard-coded IPs and anything bypassing your resolver |
| 10:08 | `dig` tests for each trigger; confirm SOA of `rpz.saltbush.example` in the replies | Prove each rule fires; check good names still resolve |
| 10:10 → | Alert on any RPZ log line `via ...rpz.saltbush.example` for IR-4733 rules | New hits = new victims |

**What happened next.** At 11:32 the RPZ log showed an `NSDNAME` rewrite for `p7xk2v9nq.example` from `10.20.44.17` — a name nobody had seen, served by the attacker's nameserver. That client was **`FIN-LT-0601`**, a third infected laptop whose C2 name had failed and which had dropped into its DGA. The nameserver rule caught it on the first DGA attempt. Sysmon event 22 on that laptop named the same `synchelper.exe`, and it was isolated at 11:36.

The lesson: each trigger covered a different escape route — the name (QNAME), the hosting (IP), and the infrastructure behind the names (nameserver) — and the RPZ log turned the block into a detector.

## The 2026 view { #trends }

!!! success "[2026 Current] Still valid"
    The map of application-layer handles, the DGA and fast-flux problem, the three RPZ situations (bad domain, bad IP, bad nameserver), the trade-off that IP and nameserver triggers must resolve first, and the advice to block dynamic DNS parent domains or put a warning page in front of them all hold. RPZ is still supported by BIND, Unbound (QNAME and response-IP triggers since version 1.10, with more trigger types added since — check your version), PowerDNS Recursor and Knot Resolver, and RPZ feeds are still a standard way to receive DNS threat intelligence.

!!! info "[Changed] What has changed"
    - **Protective DNS has become a service.** Many organisations now point their resolvers (or their endpoints) at a cloud **protective DNS** service that applies vendor threat intelligence and categories such as "newly registered" and "dynamic DNS" for them. Governments run their own: in Australia, ASD's **AUPDNS** has been offered to government entities since 2021, and in the US, CISA's Protective DNS resolver reached general availability for federal agencies in 2024. Your own RPZ stays useful for *incident-specific* blocks that a feed won't know about.
    - **DNS filtering travels with the device.** Secure service edge (SSE) agents and EDR features (for example web content filtering and custom domain/IP indicators enforced by the endpoint's network protection) apply DNS and URL blocks on laptops off the corporate network, which a resolver-only RPZ can't reach.
    - **Encrypted DNS is the main bypass.** DNS over HTTPS (DoH) built into browsers, apps and malware (DoH as a tunnel is listed under **T1572**) skips your resolver entirely. Enterprise browser policies can turn browser DoH off or point it at your resolver, and the Firefox "canary domain" (answering NXDOMAIN for `use-application-dns.net`) disables Firefox's default DoH — though not DoH the user turned on manually. Pair this with blocking outbound 53/853 and known public DoH endpoints at the firewall.
    - **Encrypted Client Hello (ECH)**, now enabled in major browsers for servers that support it, hides the real site name in TLS, which makes DNS one of the last places a network defender can still see — and block — the name.
    - BIND now prefers the words `primary`/`secondary` over `master`/`slave` in configs, and Microsoft documentation moved from docs.microsoft.com to learn.microsoft.com.

!!! warning "[Caution] What is wrong or risky to do the old way"
    - **[Correction] "A domain block never touches the attacker's server."** Only if your resolver is set not to recurse for QNAME matches (BIND `qname-wait-recurse no`). By default, BIND still looks the real name up — the attacker can see your resolver asking.
    - **Wildcards don't match the parent name.** `*.bad.example` does not block `bad.example`; write both.
    - **Check shared infrastructure before IP and nameserver rules.** An IP trigger on a CDN address or an NSDNAME trigger on a big DNS host can take out hundreds of legitimate sites.
    - **RPZ only blocks lookups through *your* resolver.** Hard-coded IPs, DoH, a different resolver, cached answers (clients and browsers may keep the real answer until its TTL expires — flush DNS on known victims) and already-open connections all slip past. Always pair with a firewall block and host-based containment.
    - **Keep client IPs in your logs.** If RPZ sits behind a forwarder, the log shows the forwarder. Log at the first hop.
    - **`0.0.0.0` is not neutral everywhere.** On most systems it fails fast, but some software treats it as "this host". NXDOMAIN or a sinkhole redirect is more predictable.
    - **Windows DNS Server has no RPZ.** Its DNS policies (`Add-DnsServerQueryResolutionPolicy` with `-Action DENY` or `IGNORE` on an `-FQDN` criterion) can block names, but they have no IP or nameserver triggers. Many Active Directory shops forward to a resolver that does RPZ, or use a protective DNS service.
    - **Expire and review.** Give every incident rule a case number and a review date. A forgotten "temporary" DNS block is tomorrow's mystery outage, and a dynamic DNS block without an exception process will be quietly worked around.

## Practice questions { #quiz }

### Question 1

A colleague wants to block a phishing kit's IP `203.0.113.140` with an RPZ IP trigger because "it catches all their domains". What do you check first, how do you write the rule, and what is one thing an IP trigger cannot do that a QNAME trigger can?

??? success "Answer and explanation"
    **Check whether the IP is shared.** Use passive DNS (and your own DNS logs) to see how many names point at `203.0.113.140` and whether any of your users visited any of them for legitimate reasons. If it's a shared hosting box or a CDN edge, the rule would block unrelated sites — use QNAME rules for the specific names instead. If it's dedicated attacker infrastructure, the rule is `32.140.113.0.203.rpz-ip CNAME .` — prefix length 32, octets reversed, the `rpz-ip` label, and `CNAME .` for NXDOMAIN. What it **cannot** do is act on the question alone: the resolver must actually resolve the name to see the IP in the answer, so the DNS lookup still reaches the attacker's infrastructure. A QNAME rule (with `qname-wait-recurse no`) can answer without contacting anything outside. Pair the IP trigger with a firewall block on the same IP for hard-coded connections.

### Question 2

Malware falls back to a domain generation algorithm that creates 300 new names a day. Blocking yesterday's names did nothing. Which RPZ trigger would you reach for, why does it work, and what would you check before using it?

??? success "Answer and explanation"
    An **NSDNAME** (or **NSIP**) trigger on the **nameservers** that the attacker's DGA domains are delegated to. The names change every day, but the domains the attacker actually registers still need authoritative nameservers, and attackers often reuse their own. A rule such as `ns1.flux-host.example.rpz-nsdname CNAME .` blocks every name served by that nameserver, including names that haven't been generated yet. Before using it, check that the nameserver isn't **shared** — if the DGA domains are hosted at a large DNS provider, the rule would block a huge number of legitimate domains — and fall back to IP triggers, firewall blocks and host containment instead. Also check your resolver version supports nameserver triggers, and watch the RPZ log: an NSDNAME hit on a name nobody has seen before is a strong sign of another infected host running the fallback.

### Question 3

You add `*.dyn-home.example CNAME sinkhole.saltbush.example.` to the policy zone. A manager asks why you're blocking a "well-known, legitimate service". Explain the reasoning in a few sentences, list two things you did before the change, and say what an alternative to a hard block looks like.

??? success "Answer and explanation"
    Dynamic DNS hostnames are free, need no personal information and can be repointed in seconds, which is exactly why attackers use them for command and control and phishing — while almost no business-critical site is hosted on one. So one wildcard rule removes a whole class of attacker infrastructure for very little business cost. Before the change: a **historical check** of 30 days of DNS logs for that parent domain, and **exceptions** for the legitimate uses found (for example `nas-albury.dyn-home.example CNAME rpz-passthru.`, so it still resolves and is logged); also add the bare `dyn-home.example` line, because the wildcard alone doesn't match it. The redirect itself is already gentler than NXDOMAIN, because the sinkhole can show a warning page and log what was tried. A further alternative is a **splash page on the web proxy** for the dynamic DNS category, with a "continue" button: people who really need the site can click through (and are logged), while malware, which doesn't click buttons, fails.

## Related { #related }

- [Layer 4 and Host-Firewall Containment](layer4-firewall.md) — port blocks, default outbound deny and the firewall rules that pair with DNS blocks
- [Physical, Layer 2 and Layer 3 Containment](layer2-layer3.md) — IP blocks, fast flux and null routes
- [Containment and the Trust to Act](containment-trust.md) — choosing and layering blocks; historical checks
- [Understanding DNS](../dns/understanding-dns.md) — queries, responses, delegation and nameservers
- [DNS abuse](../dns/dns-abuse.md) — unauthorised DNS, record tampering and tunnelling
- [Encrypted DNS](../dns/encrypted-dns.md) — DoH, DoT and how they bypass your resolver
- [Domain signals](../dns/domain-signals.md) — newly registered domains, DGA-looking names and other signs of evil
- [SOAR use cases and tools](../automation/use-cases-tools.md) — automating blocks with approvals and expiry
