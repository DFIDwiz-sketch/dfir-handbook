---
title: "Email, Web and Host Containment — SMTP Blocks and Response Options, Proxy/IPS/NGFW Blocking, Web Application Firewalls, Host- and File-Based Blocks, and Containment Across Every Layer"
tags:
  - training
  - blue-team
  - soc
  - incident-response
  - containment
  - email
  - web
---

# Email, Web and Host Containment — SMTP Blocks and Response Options, Proxy/IPS/NGFW Blocking, Web Application Firewalls, Host- and File-Based Blocks, and Containment Across Every Layer { #smtp-proxy-waf-host }

!!! abstract "What this page covers"
    The last page of the containment section finishes the climb up the stack and then comes back down to the host. First **email**: what a mail system can block on (sending IP, domain, sender address, headers, body content, attachments, language, country), why **content** rules matter when a spam wave shares no network indicators, and the menu of **actions** that is wider than "drop or allow" — junk folder, delete, forward to the SOC, a spam header, a subject prefix, quarantine or attachment removal — chosen by how sure you are and how much a mistake would cost. Then the email **response habits** that keep the SOC trusted: block at delivery, manage a block list that grows forever, give feedback on user reports (and reward the best reporters), teach users malicious versus bulk mail, and **always do a test run** before deleting or blocking mail. Rules are shown concretely: a Postfix `header_checks` file and Microsoft 365 transport rules in audit mode, explained line by line. Next the **web**: what a proxy, IPS or next-generation firewall can block on from Layer 3 to Layer 7 plus metadata such as category, risk and user, with a proxy access-control list explained line by line; and the **web application firewall (WAF)** for *inbound* HTTP attacks on your own sites — virtual patching an injection attempt and catching data theft with a honeytoken, with a rule set explained line by line. Then **host- and file-based containment**: blocking files by hash, publisher, path, name, parent or command line with EDR, application control and antivirus; blocking network traffic on the host with the firewall, EDR network protection, the hosts file or a blackhole route — and the Windows events that prove each one fired. The page ends with a **summary of containment across every layer** and a worked phishing incident contained at email, web and host at once. The 2026 view covers cloud email security and automated post-delivery removal, encrypted client hello, the end of support for a long-time open-source WAF engine, the rename of Windows application control, and EDR indicators.

!!! note "Labels"
    **[Supplement]** = practical material you need to know, **[Correction]** = a commonly repeated claim that is wrong or outdated, **[Changed]**/**[Caution]** = what has changed recently and what is risky to do the old way. The organisation (Saltbush Freight), hostnames, usernames, email addresses, case numbers, domains (all under `.example`), IPs, file names, hashes, counts and all timings are invented for illustration (documentation and private IPs). Public tools, products, standards and services are named only to describe what they do.

## The 8 key points { #key-points }

1. **Email blocks** can use the sending IP, domain, sender address, header details, body content, attachment content, language and country. **Content-based** rules (an attachment name, a link, a phrase) are what stop a spam wave that comes from many different addresses with no network indicator in common.
2. Email isn't a packet that is simply dropped or passed. The **actions** range from gentle to final: tag with a header, prefix the subject, move to junk, quarantine or strip attachments, forward to a SOC mailbox, delete. Pick by **certainty** and **cost of being wrong**.
3. **Delivery is the best place for a block** — the attacker never gets a foothold. But mail is business-critical: **do a test run** (audit mode, or a search of past mail) before you delete or block anything. Nothing loses the SOC its authority faster than blocking the company's important email.
4. Responding to **user reports** — with feedback, accuracy tracking and even a monthly prize for the best reporter — trains users to report real phishing rather than bulk marketing, and keeps the report button useful.
5. **Proxies, IPS and next-generation firewalls** see up to Layer 7: domain, IPs, ASN, port, TLS certificate details, URL (with regular expressions), method, User-Agent, Referer, MIME type, status code, content, protocol — plus metadata such as **category, risk level and username**. With one of these in the path, almost any outbound web traffic can be blocked.
6. A **web application firewall (WAF)** protects *your own* web applications from *inbound* HTTP attacks. Because it understands HTTP — and, as a module in the web server, sees traffic after TLS is decrypted — it can block injection attempts (virtual patching) and stop data leaving (honeytokens) where an NGFW can't.
7. **Host and file containment**: block files by **hash** (weak against polymorphic malware), **publisher, path, name, parent process or command line** (much stronger) with EDR, HIPS, antivirus custom signatures and application control; block traffic on the host with the firewall, EDR network protection, the **hosts file** or a blackhole route.
8. **Contain across the whole kill chain and every layer**: physical and link (unplug, VLAN, ACL), network and transport (firewalls, routers, DNS), application (proxy, NGFW, IPS, WAF, SMTP) and host (EDR, HIPS, application control, DNS, AV, exploit protection). The right mix depends on the asset — does it leave the network, what can it reach, how urgent is it?

## Why this matters in a SOC { #why }

Most intrusions a SOC handles arrive one of two ways: someone **received** something (an email, a link, a download) or someone **attacked a service you expose** (your website, your VPN, your mail portal). The tools on this page sit exactly on those two paths. A mail rule removes the lure from every inbox before the next person clicks it. A proxy rule stops the second-stage download for everyone. A WAF rule stops the injection attempt against the website while the developers write the real fix. And when something has already landed on a laptop, host- and file-based blocks follow that laptop home.

The other reason is **precision**. These are the most targeted blocks you have: not "block this IP", but "block emails with *this* attachment name", "block *this* URL path", "block *this* executable from *this* folder". Precise blocks have small side-effects — and small side-effects are what let the SOC act quickly without asking permission every time.

## SMTP-based blocks { #smtp-blocks }

### What you can block on { #smtp-handles }

When you're containing an email-based attack (**T1566** — phishing, with attachment **T1566.001** or link **T1566.002**), what your mail system can do decides how precise you can be. Most modern gateways and cloud mail services can match on:

| Handle | Example | Notes |
| --- | --- | --- |
| **Sending IP** | `198.51.100.77` | Easily rotated by botnets; good for a single compromised partner server |
| **Domain** | Envelope sender or From domain `invoices-portal.example` | Check SPF/DKIM/DMARC results too — a spoofed domain needs a different fix |
| **Sender address** | `accounts@invoices-portal.example` | Precise; weak against a wave from many addresses |
| **Header details** | `Reply-To`, `X-Mailer`, `Message-ID` pattern, `Received` path | Often the only thing a spam wave's messages have in common |
| **Mail content** | A phrase, a URL or URL domain in the body | Lets you hit a wave that varies sender and subject |
| **Attachment content** | File name, extension, true file type, hash, macros, password-protected archive | Extension and true type are sticky; hashes change per message |
| **Language / character set** | Messages in a language the business never uses | Coarse, but low-cost for some organisations |
| **Country / region** | Sending infrastructure geolocated to an unexpected region | Coarse; easy for attackers to route around |

The key insight is that **content** matters more than network indicators for email. A modern phishing wave might come from 400 compromised mailboxes on 300 IPs with 20 subject lines, but every message carries the same attachment name pattern or links to the same URL path. A rule on that is laser-precise.

### What you can do instead of just "block" { #smtp-actions }

A firewall either drops a packet or passes it. Email gives you a menu:

| Action | What the user experiences | Reversible? | Use when |
| --- | --- | --- | --- |
| **Add a spam header** (header injection) | Their mail client marks it spam/suspicious based on the header | Yes — it's just a label | Low certainty; you want clients and later rules to act on it |
| **Prefix the subject** (e.g. `[SUSPICIOUS]`) | A visible warning in the inbox | Yes | Low–medium certainty; teaches users |
| **Move to junk folder** | Message is in Junk, not Inbox | Yes — the user can still open it | Medium certainty |
| **Quarantine / strip attachments** | Message held, or delivered without the file; user must request release | Yes — admin can release | High certainty about the file, less about the message |
| **Forward (or copy) to the SOC** | Possibly nothing — or delivered as normal | — | Always useful alongside another action: analysis and trend tracking |
| **Delete completely** | Nothing — it never arrives | **No** (unless the system keeps a copy) | High certainty, high harm |

You combine them. A typical ladder: *possible* phishing gets a header and a subject prefix; *likely* phishing is quarantined and copied to the SOC; *confirmed* malicious mail with a dangerous attachment is deleted at delivery and copied to the SOC. Forwarding identified malicious mail to a SOC-controlled mailbox is the underrated one — it gives you a stream of real samples for analysis, and lets you count waves over time.

### Writing the rules — a Postfix example { #postfix }

On a self-run mail gateway such as Postfix, header and attachment rules live in a lookup table of regular expressions. A small `header_checks` file for an incident:

```text
# /etc/postfix/header_checks  (regexp table)
# IR-4790 invoice-lure wave, 2026-12-02
/^Subject:.*Remittance advice ref [0-9]{6}/      PREPEND X-Saltbush-Suspect: IR-4790
/^From:.*@invoices-portal\.example/              REDIRECT soc-samples@saltbush.example
/^Content-(Type|Disposition):.*name="?[^"]*\.(iso|img|vhd|lnk|js|hta)"?/   REJECT Attachment type not accepted
```

And the line in `main.cf` that turns it on (checked against every header, including MIME part headers):

```text
header_checks = regexp:/etc/postfix/header_checks
```

Line by line:

- `/^Subject:.*Remittance advice ref [0-9]{6}/` — a regular expression applied to each header line. `^Subject:` anchors to the Subject header; `.*` allows anything before the lure text; `[0-9]{6}` matches the six-digit reference number the wave varies. `PREPEND X-Saltbush-Suspect: IR-4790` **adds a header** — the gentle action. Your clients or a later rule can act on it, and you can search for it.
- `/^From:.*@invoices-portal\.example/` — any From header at the attacker's domain (`\.` matches a literal dot). `REDIRECT soc-samples@saltbush.example` sends the message to the SOC mailbox **instead of** the recipient — containment and sample collection in one.
- `/^Content-(Type|Disposition):.*name="?[^"]*\.(iso|img|vhd|lnk|js|hta)"?/` — MIME headers that name an attachment. `(Type|Disposition)` covers both places a file name can appear; `name="?` the parameter, with optional quotes; `[^"]*` the file name; `\.(iso|img|...)` the extensions commonly abused to smuggle malware past filters. `REJECT` refuses the message during the SMTP conversation, so the **sender** gets an error and nothing is stored.

Other actions in the same table include `DISCARD` (accept and silently drop), `HOLD` (keep in the queue for an admin — a quarantine), `WARN` (log only — **your test run**) and `PREPEND`. Reload with `postfix reload`. Note the trade-off with `REJECT`: it's clean, but it tells the attacker their message was blocked.

**Test run first.** Before any rule says `REJECT`, `DISCARD` or `REDIRECT`, run it as `WARN` for a few hours and read the log:

```text
Dec  2 10:41:07 mx1 postfix/cleanup[48211]: 4QxK2m1Zz8: warning: header Subject: Remittance advice ref 448120 from mail.partner-co.example[192.0.2.40]; from=<ap@partner-co.example> to=<j.ward@saltbush.example>
```

Reading it: `4QxK2m1Zz8` is the queue ID; `warning: header Subject: ...` is the header that matched; `from mail.partner-co.example[192.0.2.40]` is the sending server. And `from=<ap@partner-co.example>` is a real supplier — their genuine remittance emails use the same wording. Good thing this was a test: the subject rule needs tightening (for example, combine it with the sender domain) before it does anything harsher than tagging.

### The same in Microsoft 365 — transport rules in audit mode { #exo-rules }

In Exchange Online, the equivalent is a mail flow (transport) rule. PowerShell makes it repeatable and reviewable:

```powershell
New-TransportRule -Name "IR-4790 quarantine lure attachments" `
    -FromScope NotInOrganization `
    -AttachmentExtensionMatchesWords "iso","img","vhd","lnk" `
    -SubjectContainsWords "Remittance advice ref" `
    -Quarantine $true `
    -BlindCopyTo "soc-samples@saltbush.example" `
    -Mode Audit `
    -Comments "IR-4790 test run; review 2026-12-03"
```

Parameter by parameter:

| Parameter | Value | What it does |
| --- | --- | --- |
| `-Name` | `"IR-4790 ..."` | Readable name starting with the case number, so your rules are easy to find and remove |
| `-FromScope` | `NotInOrganization` | Only external senders |
| `-AttachmentExtensionMatchesWords` | `"iso","img","vhd","lnk"` | Matches attachments with those extensions |
| `-SubjectContainsWords` | `"Remittance advice ref"` | **And** the subject contains this phrase (conditions are combined with AND) |
| `-Quarantine` | `$true` | Action: send the message to the hosted quarantine |
| `-BlindCopyTo` | SOC mailbox | Action: a hidden copy to the SOC for analysis |
| `-Mode` | `Audit` | **Test run**: the rule is evaluated and logged, but the actions are *not* taken. Switch to `Enforce` after review |
| `-Comments` | text | Why the rule exists and when to review it |

Other actions on the same cmdlet cover the rest of the menu: `-PrependSubject "[SUSPICIOUS] "`, `-SetHeaderName`/`-SetHeaderValue` (header injection), `-SetSCL` (spam confidence level, which sends it to junk), `-RedirectMessageTo`, `-DeleteMessage $true`. After a few hours, check what matched (the message trace / rule reports) and, only if the hits are all bad, run `Set-TransportRule -Identity "IR-4790 quarantine lure attachments" -Mode Enforce`.

### Response habits for email { #smtp-response }

If your team blocks mail, pulls messages out of inboxes, or sits behind the company's "report phishing" button, a few habits make the difference between a trusted service and a feared one.

- **Block at delivery whenever you can.** A message stopped at the gateway is an attack that never started.
- **Plan for the block list that only grows.** Every sender, domain and pattern you add stays forever unless someone removes it. Give each entry a case number and an expiry or review date, and prune regularly — old entries slow mail flow, hide in rule sprawl and occasionally block a domain that has since changed hands.
- **Respond to user reports.** Tell the reporter what the email was ("confirmed phishing — removed from 37 mailboxes, thank you" or "this is marketing mail, use *Block sender* instead"). Feedback trains people, and tracking each reporter's accuracy shows who to trust. Rewarding the most accurate reporter each month is a simple way to gamify it.
- **Teach the difference between malicious and bulk mail.** Much of what users report is unwanted newsletters. That clogs the SOC queue. Teach users that the report button is for mail that tries to trick them; unwanted marketing goes to unsubscribe or *Block sender*.
- **Test before you delete.** Post-delivery removal ("search and purge") is powerful and final. Run the search, look at the hit count and a sample of hits, and *then* purge. A search for "invoice" that hits 41,000 messages is a sign your query is wrong, not that the attack is huge.

## Blocking with a proxy, IPS or next-generation firewall { #proxy-ngfw }

Beyond DNS, the devices that see all the way up to Layer 7 give you the most control over **outbound** web traffic. Proxies, network IPS and next-generation firewalls (NGFW) can block on:

| Layer | Handles |
| --- | --- |
| Layer 3 | Domain, source IP, destination IP, **ASN** (the network owner — block a whole bullet-proof hoster) |
| Layer 4/5 | Port number, **TLS certificate details** (issuer, subject, self-signed, validity dates), TLS fingerprint |
| Layer 7 | **URL** (including regular expressions), method, User-Agent, Referer, MIME type, status code, content, protocol (HTTP(S), FTP, SSH) |
| Metadata | **Category** ("newly registered", "dynamic DNS", "malware"), **risk level**, **username** |

The metadata row is the one people forget. A proxy that authenticates users can block a single compromised account's web access, or apply a stricter policy to a high-risk group. A category block on "newly registered domains" blunts a large share of fresh phishing and malware infrastructure in one rule.

### A proxy rule set, line by line { #squid }

Here is the incident part of a Squid proxy configuration. Squid builds rules from named **ACLs** (lists of things to match) and then **http_access** lines that allow or deny combinations of them, read top to bottom; the first matching line wins.

```text
# IR-4790 containment rules - review 2026-12-16
acl ir4790_domains dstdomain .files-relay.example .invoices-portal.example
acl ir4790_urlpath urlpath_regex -i ^/dl/[a-f0-9]{16}/remit_[0-9]+\.(iso|img)$
acl ir4790_ua browser -i ^SyncHelper/[0-9.]+$
acl dyn_dns dstdomain .dyn-home.example

http_access deny ir4790_domains
http_access deny ir4790_urlpath
http_access deny ir4790_ua
http_access deny dyn_dns
# ... the organisation's normal allow rules follow here ...
```

- `acl ir4790_domains dstdomain .files-relay.example .invoices-portal.example` — an ACL named `ir4790_domains` of type `dstdomain` (destination domain). The **leading dot** means "this domain and every subdomain".
- `acl ir4790_urlpath urlpath_regex -i ^/dl/[a-f0-9]{16}/remit_[0-9]+\.(iso|img)$` — matches the **path** of the URL (after the host name) against a regular expression, case-insensitively (`-i`). `^/dl/` the path starts with `/dl/`; `[a-f0-9]{16}` a 16-character hex token; `/remit_[0-9]+` the lure file name with a number; `\.(iso|img)$` ending in `.iso` or `.img`. This catches the download path **on any host**, even a compromised legitimate site the attacker moves to.
- `acl ir4790_ua browser -i ^SyncHelper/[0-9.]+$` — the `browser` ACL type matches the **User-Agent** header. The malware's hard-coded User-Agent (`SyncHelper/2.1.4`, say) is a gift: no real browser sends it.
- `acl dyn_dns dstdomain .dyn-home.example` — the dynamic DNS parent domain from the previous page, enforced at the proxy as well.
- `http_access deny ...` — each line denies requests that match that ACL. They must come **before** the normal allow rules, because the first match wins.

What a blocked request looks like in the Squid access log:

```text
1796208124.512    0 10.20.30.41 TCP_DENIED/403 3921 GET http://cdn-a.files-relay.example/dl/9f2c41aa07be13d5/remit_448120.iso m.okafor HIER_NONE/- text/html
```

Field by field: `1796208124.512` the time as a Unix timestamp; `0` milliseconds taken; `10.20.30.41` the client; `TCP_DENIED/403` Squid denied it and returned HTTP 403; `3921` bytes of the error page sent back; `GET` and the full URL; `m.okafor` the authenticated user; `HIER_NONE/-` no upstream server was contacted; `text/html` the type of the error page. That line gives you the user and host to contain next.

(For HTTPS, a proxy only sees the path and User-Agent if it **decrypts** TLS. Without decryption it sees the host name from the CONNECT request or the TLS SNI — and see the 2026 view on encrypted client hello.)

## Web application firewalls { #waf }

A **web application firewall (WAF)** is the tool many analysts know least, and it does a different job from everything else on this page: it protects **your own web applications** from **inbound** attacks (**T1190** — exploit public-facing application). Think of it as a made-to-measure suit of armour for one web application, rather than a wall around the whole site.

It isn't a firewall in the usual packet sense. It parses HTTP the way the application does — parameters, cookies, headers, JSON bodies — so it can recognise an SQL injection in a form field, a path traversal in a URL, or a server response that contains data it shouldn't. A WAF can run:

- as a **cloud service** in front of the site, forwarding only clean traffic;
- as a separate **appliance or reverse proxy / load balancer** in front of the web servers;
- as a **module inside the web server software** itself.

The module form has a special advantage: it sees the traffic **after TLS decryption** on the way in and **before encryption** on the way out, so it can inspect both requests and responses in full.

### Two WAF rules, line by line { #modsecurity }

The rule language below is the open-source ModSecurity format, which other engines (such as Coraza) also understand. First, **virtual patching**: the developers need two days to fix an injectable `id` parameter on the order-tracking page, and the attacker is already probing it.

```text
SecRule REQUEST_FILENAME "@streq /track/order.php" \
    "id:1047901,phase:2,deny,status:403,log,auditlog,\
    msg:'IR-4802 virtual patch: non-numeric order id',\
    chain"
    SecRule ARGS:id "!@rx ^[0-9]{1,10}$"
```

- `SecRule REQUEST_FILENAME "@streq /track/order.php"` — a rule on the **path of the request**; `@streq` means "string equals". Only this page is affected.
- `id:1047901` — every rule needs a unique ID (here in a local range). It appears in logs and lets you disable or tune the rule later.
- `phase:2` — run after the **request body** has been read, so form parameters sent by POST are available as well as the query string.
- `deny,status:403` — block the request and return HTTP 403.
- `log,auditlog` — write to the error log and the detailed audit log.
- `msg:'...'` — the message in the log, with the case number.
- `chain` — this rule only fires if the **next** rule also matches (an AND).
- `SecRule ARGS:id "!@rx ^[0-9]{1,10}$"` — look at the `id` parameter; `@rx` is a regular expression; `!` negates it. So: "if `id` is **not** 1 to 10 digits". A real order ID (`id=448120`) passes; `id=448120' OR '1'='1` is blocked. This is an **allow-list**, the strongest form of virtual patch: rather than trying to recognise every attack, it only lets the expected shape through.

Second, a **honeytoken** to catch data theft. A fake customer record whose email field contains a unique marker (`ht-7f3a9c21@saltbush.example`) is planted in the database. No real page ever shows it. If it appears in a **response**, someone is dumping the table:

```text
SecResponseBodyAccess On
SecRule RESPONSE_BODY "@contains ht-7f3a9c21@saltbush.example" \
    "id:1047910,phase:4,deny,status:500,log,auditlog,\
    msg:'IR-4802 honeytoken in response - possible data exfiltration'"
```

- `SecResponseBodyAccess On` — the WAF must be allowed to buffer and inspect **response bodies** (off by default in many setups for performance).
- `RESPONSE_BODY "@contains ..."` — search the page being sent back for the marker.
- `phase:4` — the response-body phase: the server has built the page, but it hasn't left yet.
- `deny,status:500` — stop the response; the attacker gets an error instead of the data, and you get an alert with the request that caused it.

Public rule sets (such as the OWASP Core Rule Set) give broad protection out of the box; incident rules like these are the targeted additions a SOC writes during an attack.

## Host- and file-based containment { #host-file }

### Blocking files and programs { #block-files }

To stop a file from opening or a program or script from running, know every tool your team has — and how fast you can add an entry to each one's block list:

| Tool | What it can block on | Notes |
| --- | --- | --- |
| **EDR** | Hash; often certificate/publisher; custom indicators; behaviour | Usually the fastest: one indicator, pushed to every agent |
| **Host intrusion prevention (HIPS)** | Behaviour, process, file and registry actions | Often part of an endpoint suite |
| **Antivirus custom signatures** | Hash, byte patterns | Useful where EDR isn't deployed |
| **Application control** (Windows App Control for Business — formerly WDAC — AppLocker, third-party) | Publisher, path, hash, file name | The strongest: a deny-by-default list stops unknown programs entirely |
| **Exploit protection** (the successor to EMET) | Exploit techniques in specific programs | Blocks the *technique*, not the file |

The most important point: **don't rely on the hash alone.** Polymorphic malware changes with every download, so the hash of the copy you analysed may never appear again. Block on what stays the same:

| Attribute | Example | Survives a re-packed sample? |
| --- | --- | --- |
| Hash (SHA-256) | `5f0c...e91a` (one sample) | No |
| Publisher / signer | A stolen code-signing certificate subject | Until the certificate is revoked or swapped |
| Path | `%APPDATA%\SyncHelper\*.exe` | Yes, until the malware changes folders |
| File name | `synchelper.exe` | Yes, until renamed |
| Parent process | `outlook.exe` → `mshta.exe` | Yes — it's about how it's launched |
| Command line | `powershell.exe -enc ...` from `winword.exe` | Yes — it's about how it behaves |

An AppLocker **deny** rule for that folder, as it appears in an exported AppLocker policy (XML), shows how simple a path block is:

```xml
<RuleCollection Type="Exe" EnforcementMode="Enabled">
  <FilePathRule Id="3d1f6a0e-5b7c-4e52-9a1d-0c8e2f4b7a91" Name="IR-4790 deny SyncHelper folder"
                Description="Review 2026-12-16" UserOrGroupSid="S-1-1-0" Action="Deny">
    <Conditions>
      <FilePathCondition Path="%OSDRIVE%\Users\*\AppData\Roaming\SyncHelper\*" />
    </Conditions>
  </FilePathRule>
  <!-- ... the existing allow rules for Windows and Program Files stay here ... -->
</RuleCollection>
```

- `RuleCollection Type="Exe" EnforcementMode="Enabled"` — the collection for executables (`.exe`, `.com`), enforced rather than audit-only (`AuditOnly`).
- `FilePathRule ... Action="Deny"` — a rule matching on **path**, set to deny. `Id` is any unique GUID; `Name` and `Description` carry the case number and review date.
- `UserOrGroupSid="S-1-1-0"` — the well-known SID for **Everyone**, so the rule applies to every user.
- `FilePathCondition Path="%OSDRIVE%\Users\*\AppData\Roaming\SyncHelper\*"` — every file in that folder under **any** user profile (`*` is a wildcard; `%OSDRIVE%` is AppLocker's variable for the system drive).

You'd merge it into the existing policy (for example `Set-AppLockerPolicy -XmlPolicy .\ir4790.xml -Merge`, or through Group Policy, Intune or the EDR console) rather than edit hosts one by one. **[Caution]** In AppLocker, once a rule collection contains *any* rule, everything not explicitly **allowed** is blocked — a policy with only this deny rule would stop every program on the machine. Deny rules belong in a policy that already has its allow rules (the default rules for Windows and Program Files at minimum). The Application Identity service must also be running for AppLocker to enforce anything.

The proof that it works is in the event log: **AppLocker event 8004** means "this executable was **blocked**" (event **8003** is the same in audit mode — "would have been blocked"). For App Control for Business, the matching Code Integrity events are **3077** (blocked, enforced) and **3076** (audit). Attackers care because these events show *their* tooling being stopped — and an attacker with admin rights may try to remove the policy, which is why central management and tamper protection matter.

### Blocking network traffic on the host { #host-network }

The host-side options for network blocks:

- **Host firewall** — inbound and outbound, by port, protocol, IP or program (covered in depth on the [Layer 4 page](layer4-firewall.md)).
- **EDR network blocks** — custom IP, URL and domain indicators enforced by the agent (on Windows this generally relies on the built-in *network protection* feature, which came from Windows Defender Exploit Guard), and full **network isolation** of a host that still keeps talking to the EDR console.
- **Hosts file** — a local name-to-address table the operating system checks **before** asking DNS. An out-of-the-box, RPZ-style block for one machine:

```text
# C:\Windows\System32\drivers\etc\hosts   (Linux: /etc/hosts)
# IR-4790 - remove after case closure
0.0.0.0   update.cdn-sync.example
0.0.0.0   cdn-a.files-relay.example
```

  Each line maps a name to `0.0.0.0`, so the connection fails at once. Limits: no wildcards (each name on its own line), programs that use DoH or their own resolver ignore it, and malware running as admin can edit it — in fact, **attackers edit the hosts file themselves** to redirect security sites or banking sites, which is why many security products alert on hosts-file changes. Treat it as a stop-gap for a host with no better tool.

- **Blackhole route** — a "null route" on the host for an IP. On Linux:

```console
$ sudo ip route add blackhole 203.0.113.66/32
$ ip route get 203.0.113.66
blackhole 203.0.113.66 table main
```

  `ip route add blackhole` tells the kernel to throw away anything addressed to that IP; `ip route get` confirms which route the kernel will use. Windows has no true blackhole route type; use a firewall rule there instead.

## Containment across every layer — summary { #summary }

When you face an active intrusion, you choose a **short-term** and a **long-term** containment, on and off the network, across the whole kill chain. The toolbox from this section in one place:

| Layer | Tools | Best at | Weak spot |
| --- | --- | --- | --- |
| Physical / link | Unplug, disable switch port, quarantine VLAN, ACL | "Go find it and disconnect it **now**" | Doesn't follow a laptop home; needs network team access |
| Network / transport | Firewalls, routers, null routes | Fast, central, for everyone behind them | IPs and ports change; can't see inside traffic |
| DNS | RPZ, protective DNS | One rule for every client; blocks before connection | Bypassed by hard-coded IPs, DoH, other resolvers |
| Application — outbound | Proxy, NGFW, network IPS | URL, category, user, content | Needs TLS inspection for full view; off-network laptops |
| Application — inbound web | WAF | Injection, virtual patching, honeytokens | Only for your own HTTP applications |
| Application — email | SMTP gateway / cloud mail rules | Stops the lure at delivery, for every inbox | Business-critical — test first |
| Host | EDR, HIPS, application control, host firewall, hosts file, AV, exploit protection | Follows the device anywhere; most precise | Can be undone by an attacker with admin rights; needs an agent |

How to choose: look closely at the **asset**. Does it move in and out of the network (a laptop)? Then host-based controls must be part of it. What else can it talk to? Then lateral-movement paths need cutting at the network. How urgent is it? A low-risk incident may need only a domain block at DNS or the proxy; a host spreading ransomware is a "disconnect it now" case. Knowing the strengths, weaknesses, risks and ease of use of each method is what lets you pick a proportionate response every time.

## A worked incident — one phishing wave, three layers { #worked-example }

**Situation.** Tuesday 10:15 UTC. Users at Saltbush report emails titled "Remittance advice ref ######" with an `.iso` attachment. One user, `m.okafor` on `FIN-LT-0442`, opened it; EDR shows `synchelper.exe` running from `%APPDATA%\SyncHelper\` and connecting to `cdn-a.files-relay.example` with the User-Agent `SyncHelper/2.1.4`.

**Scoping (10:15–10:30).** Mail trace: 212 messages in the last 3 hours from 61 different senders, all with an `.iso` attachment named `remit_<number>.iso` and a subject starting with "Remittance advice ref". 3 users opened it; EDR confirms execution only on `FIN-LT-0442`. A genuine supplier, `partner-co.example`, sends real remittance emails with the same phrase (found during the `WARN` test run) — but never with an `.iso` attachment.

**Plan:**

| Time (UTC) | Layer | Action | Why |
| --- | --- | --- | --- |
| 10:31 | Host | EDR isolation of `FIN-LT-0442`; EDR indicators for the hash **and** a path rule for `%APPDATA%\SyncHelper\*` | Known victim contained; path rule survives repacked samples |
| 10:35 | Email | Transport rule (audit → checked → enforce at 10:50): external + subject phrase + `.iso/.img/.vhd/.lnk` → quarantine + copy to SOC | Narrow enough to spare the supplier's real mail |
| 10:40 | Email | Search of delivered mail: 212 hits, sample of 20 all malicious → purge to recoverable folder | Remove the lure from every inbox before the next click |
| 10:42 | Web | Proxy deny on `.files-relay.example`, the download path regex and the `SyncHelper/` User-Agent | Stops stage two for everyone, including on any new host |
| 10:43 | DNS | RPZ QNAME rules for the C2 and download names | Covers clients that bypass the proxy |
| 10:45 | Users | Reply to every reporter: "confirmed phishing, removed — thank you" | Feedback that keeps the report button useful |

**Result.** By 11:00 no inbox held the lure, the one infected laptop was isolated, and two later attempts to open copies (from a mobile mail client sync that had cached them) failed at the proxy, which logged the user and host each time. The supplier's genuine emails kept flowing, because the test run had exposed the overlap before the rule went live.

## The 2026 view { #trends }

!!! success "[2026 Current] Still valid"
    The handles and the action menu for email, blocking at delivery, testing before deleting, answering user reports, the Layer 3–7 and metadata handles of proxies and NGFWs, the WAF's role for inbound HTTP (virtual patching, honeytokens), not relying on hashes, and choosing containment by asset across every layer are all exactly right. The Postfix, transport-rule, Squid and ModSecurity-style syntax shown still works.

!!! info "[Changed] What has changed"
    - **Email security is mostly cloud and API-based.** Many organisations use their cloud mail provider's own protection plus an integrated cloud email security product, with built-in tenant allow/block lists for senders, domains, URLs and file hashes, and **automated post-delivery removal** of messages later found to be malicious. Outlook's built-in **Report** button has replaced the older separate reporting add-in in Microsoft 365, and user-report triage with automatic feedback to the reporter is now a standard feature.
    - **AI-assisted phishing** makes lures more fluent and varied; content rules on exact wording age faster, so file type, link destination, sender authentication and behaviour matter more.
    - **Encrypted Client Hello (ECH)**, enabled in major browsers for supporting servers, hides the real host name from a network device that doesn't decrypt TLS. Proxies that terminate TLS, endpoint-based web filtering and DNS-layer blocks fill the gap.
    - **ModSecurity** lost its commercial support (Trustwave ended support in July 2024 and handed the project to OWASP; F5 ended its NGINX ModSecurity module in 2024). The rule language lives on in OWASP ModSecurity and in other engines such as **Coraza**, and the **OWASP Core Rule Set** reached version 4 in 2024. Many teams now use cloud or CDN WAFs.
    - **Windows Defender Application Control** is now called **App Control for Business**; **EMET** has been out of support since 2018, replaced by the built-in **exploit protection** in Windows. EDR "custom indicators" (file, certificate, IP, URL, domain) are the everyday way to push host blocks.

!!! warning "[Caution] What is wrong or risky to do the old way"
    - **Never purge or block mail without a test run.** Use audit/`WARN` mode or a search first, read a sample, check the count. Post-delivery purges are often limited per mailbox per action, so check the current limits before you rely on one big purge.
    - **Don't block on subject alone.** Lure wording overlaps with real business mail; combine it with attachment type, sender or link.
    - **`REJECT` tells the attacker.** For an active campaign you're tracking, quarantine or redirect to the SOC may be wiser.
    - **Don't trust a hash block for polymorphic malware.** Add path, publisher, parent-process or command-line rules.
    - **A hosts-file entry is a stop-gap, not a control** — and an unexpected hosts-file change on a machine is itself a sign of compromise (attackers use it to redirect traffic).
    - **A WAF in front of a vulnerable application is not a fix.** Virtual patches buy time; the code still needs patching, and the rule needs removing when it is.
    - **Every block needs an owner and an expiry.** Email block lists, proxy ACLs, WAF rules and EDR indicators all grow forever unless someone prunes them.

## Practice questions { #quiz }

### Question 1

A phishing wave hits 180 mailboxes from 90 different sender addresses and 70 sending IPs. Every message has a link to `https://<random>.files-relay.example/dl/<16 hex>/remit_<number>.img`. What would you block on in email and at the proxy, which action(s) would you choose for the email rule, and what do you do before switching it on?

??? success "Answer and explanation"
    Network indicators (IPs, senders) are useless here — they don't repeat. Block on **content**: in email, a rule for messages whose body contains a link to `files-relay.example` (and, if your gateway supports it, the `/dl/.../remit_...img` pattern). Good actions: **quarantine plus a copy to the SOC** — high certainty about the link, but quarantine is reversible and the copy gives you samples and counts; deleting at delivery is justifiable if the test shows only malicious hits. At the **proxy**, deny the domain with a leading-dot wildcard (`.files-relay.example`) and add a URL-path regex such as `^/dl/[a-f0-9]{16}/remit_[0-9]+\.img$`, which keeps working if the attacker moves the files to another host. Before enabling: run the email rule in **audit/WARN mode** or search past mail, check the count and a sample for false positives, and do a historical check of proxy logs for legitimate use of the domain. Then search for and purge delivered copies (again, search first, purge second), reply to the reporters, and contain anyone who clicked.

### Question 2

Explain what this rule does, line by line, and why it is called a virtual patch. Then give one thing it does *not* fix.

```text
SecRule REQUEST_FILENAME "@streq /account/statement.php" \
    "id:1049002,phase:2,deny,status:403,log,msg:'IR-4850 virtual patch',chain"
    SecRule ARGS:month "!@rx ^(0[1-9]|1[0-2])$"
```

??? success "Answer and explanation"
    The first line applies only to requests for the path `/account/statement.php` (`@streq` = string equals). `id:1049002` is the rule's unique ID; `phase:2` runs it after the request body is read, so POST parameters count; `deny,status:403` blocks with HTTP 403; `log` records it; `msg` labels it with the case; `chain` means the next condition must also match. The second line checks the `month` parameter against `^(0[1-9]|1[0-2])$` — exactly `01` to `12` — and `!` negates it, so anything **other** than a valid two-digit month is blocked. It's a **virtual patch** because it closes the hole at the WAF, in front of the application, without changing the application's code: an allow-list of the expected input shape. It does **not** fix the vulnerable code itself (the same flaw may exist on other pages or parameters, or be reachable by a path that bypasses the WAF), and it does nothing about anything the attacker already did — so the developers still need to patch, and the SOC still needs to look back at the logs for earlier successful attempts.

### Question 3

A malware sample on one laptop is repacked every time it's downloaded, runs from `%APPDATA%\SyncHelper\`, and is launched by `mshta.exe`. The laptop goes home every night. Which host-based blocks would you choose, which Windows events show they're working, and what network-level controls would you still add?

??? success "Answer and explanation"
    Not a hash block alone — the hash changes with every download. Use **EDR isolation** for the known victim now, then blocks on what stays the same: an **application control path rule** denying executables under `%OSDRIVE%\Users\*\AppData\Roaming\SyncHelper\*` (AppLocker or App Control for Business, pushed centrally), and an EDR rule or attack-surface-reduction-style control on the **parent process** (`mshta.exe` launching executables from user profiles). The host-based controls follow the laptop home, which network blocks can't. Proof: **AppLocker 8004** ("blocked"; **8003** if you ran it in audit mode first) or **Code Integrity 3077** (3076 in audit) for App Control, plus EDR alerts. Network-level, still add **DNS (RPZ) and proxy blocks** for the C2 and download domains and a **firewall** block for hard-coded IPs, so every other machine is protected and new attempts show up in logs as scoping leads. A hosts-file entry is only a stop-gap if nothing better is available.

## Related { #related }

- [Application-Protocol Blocks and DNS Firewalls](dns-rpz.md) — the handle map and response policy zones
- [Layer 4 and Host-Firewall Containment](layer4-firewall.md) — host-firewall rules and default outbound deny
- [Containment and the Trust to Act](containment-trust.md) — layering blocks and earning the trust to use them
- [SMTP delivery](../email/delivery-smtp.md) and [email headers](../email/email-headers.md) — the protocol behind the email rules
- [Evil HTTP and reputation](../http-analysis/evil-http-and-reputation.md) and [TLS fingerprints and TLS 1.3](../http-analysis/tls-fingerprints-tls13.md) — what proxies and NGFWs look at
- [Application control, FIM and persistence](../endpoint-defense/appcontrol-fim-persistence.md) — AppLocker and App Control in depth
- [PAW, EDR, DLP and UEBA](../endpoint-defense/paw-edr-dlp-ueba.md) — EDR isolation and indicators
- [Phishing delivery](../../../adversary/phishing-delivery.md) — how the lures in this page's examples are built
