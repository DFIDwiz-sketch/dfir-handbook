---
title: "4.1 — How email gets delivered: MUA, MSA, MTA, MX, MDA, and reading Received headers"
tags:
  - training
  - network-forensics
  - email
  - smtp
---

# 4.1 — How email gets delivered: MUA, MSA, MTA, MX, MDA, and reading Received headers { #email-path-and-headers }

!!! abstract "Scope of this lesson"
    - The **roles** a message passes through on its way from the sender's program to the recipient's inbox (MUA, MSA, MTA, MX, MDA)
    - The ports mail uses (25, 587, 465, plus 110/995 and 143/993 for collecting mail) and a **[Supplement]** on where port 465 stands today
    - Why the **envelope** (SMTP's `MAIL FROM` and `RCPT TO`) and the **letter** (the message's `From:` and `To:`) are different things
    - Reading `Received:` headers **from the bottom up**, and lining up time zones to work out the time between hops
    - Standing up three mail servers, sending one genuine message and **one forged message**, and telling them apart using headers, server logs and packets (tested)
    - How far down the headers you can trust: **headers added by your own organisation's servers** versus everything below them
    - **[Supplement]** SPF, DKIM, DMARC and `Authentication-Results:`, and the big mail providers' sender requirements (2024–2025)

!!! note "Lab environment and notation"
    **(Lab output)** was produced in this working environment (Ubuntu 24.04) around midday on 2026-12-10 (KST). Five addresses were added to the loopback device and three Postfix 3.8.6 instances were started to stand in for "the sending company's mail server", "the receiving company's MX" and "the receiving company's mailbox server". swaks 20240103.0 played the mail program, capture used dumpcap 4.2.2, and analysis used tshark 4.2.2 and the `email` module from the Python 3.13 standard library. The case is **(Hypothetical)**, and every person's name, domain and address is made up.

## 1. Situation: a "change of bank details" email from a supplier { #situation }

**(Hypothetical)** Jisoo Kim (`jkim@corp.example`) from the finance team brings two emails to the security team. Both appear to come from Jihyun Park (`jhpark@vendor.example`), their contact at a supplier. The first is a run-of-the-mill note saying the Q3 price list is up on the portal. The second, which arrived 20 seconds later, says the supplier's bank account has changed from this month. Jisoo asks: "Did Jihyun really send both of these?"

The "From" shown in a mail program is just **text the sender can write however they like**. To answer the question, you need to look at **which servers the message actually passed through**. That path is left behind in the `Received:` lines of the message header, and for the leg your own organisation received, it's also in the mail server's logs and in network captures. In this lesson you'll learn to read that path, then recreate the same situation yourself and check it.

## 2. Why SMTP still matters { #why-smtp }

SMTP (Simple Mail Transfer Protocol) dates back to the early days of the internet, but it still does almost all of the work of moving mail between organisations. Even when users never touch SMTP directly, as with webmail or Outlook, the moment a message leaves the company it travels by SMTP.

Mail matters to an investigator for three reasons.

1. **It's the last leg of phishing.** A targeted phishing email almost always crosses its final hop before the recipient's mailbox over SMTP. If you can see that leg, you can tell where the message came from and what was attached. Pull out the attachment and you can hand the initial malicious file to the analysis team, and that analysis leads to new indicators (IOCs).
2. **It's an exfiltration channel.** Insiders still send material out through company mail, and malware such as keyloggers still mails what it collects to external accounts.
3. **Telling forged from genuine.** You need to know how headers are built, and how they're forged, so you don't waste time on red herrings.

## 3. The roles a message passes through { #roles }

**Analogy: international post.** You write a letter (the mail program), drop it at the counter of your local post office (submission), the post office passes it on to sorting centres and flights (relay), the post office in the destination country takes it in (the designated receiver), and it ends up in the recipient's letterbox (delivery). Each post office stamps a **postmark** on the letter as it goes through. A message's `Received:` headers are those postmarks.

**Where the analogy breaks down.** A real postmark is hard to forge, but a `Received:` header is **just text**. The sender can stamp a few fake postmarks on the message before it ever leaves. And while the post office only looks at the envelope, a mail server receives the envelope (SMTP commands) and the letter (message headers) separately, and generally passes the message on even when the two don't match (section 5).

**How it actually works.** A message's journey is described in terms of five roles.

| Role | Name | What it does | Examples |
| --- | --- | --- | --- |
| MUA | Mail User Agent | The program people use to write and read mail | Outlook, Thunderbird, macOS Mail, a phone's mail app |
| MSA | Mail Submission Agent | The server software that **first accepts** a message from the MUA. Usually requires a login | Port 587/465 on the company mail server |
| MTA | Mail Transfer Agent | Server software that **relays** the message to the next server. There can be several hops | Postfix, Exim, Sendmail, Exchange's transport service |
| MX | Mail Exchanger | The server **designated to receive** mail for the destination domain, advertised by a DNS MX record | `mx1.corp.example`, the MX for `corp.example` |
| MDA | Mail Delivery Agent | Puts the message in the mailbox and hands it over when the user logs in | Mailbox store, POP3/IMAP server, Exchange mailbox |

**Figure 1. The mail path in this lesson's lab**

```mermaid
flowchart LR
    A["MUA<br/>Jihyun's PC<br/>10.20.0.15"] -- "SMTP 587<br/>(submission)" --> B["MSA/MTA<br/>smtp.vendor.example<br/>198.51.100.25"]
    B -- "SMTP 25<br/>(across the internet)" --> C["MX<br/>mx1.corp.example<br/>203.0.113.25"]
    C -- "SMTP 25<br/>(internal relay)" --> D["MDA<br/>mbx.corp.example<br/>10.10.1.40"]
    D -- "IMAP/POP3/MAPI etc." --> E["MUA<br/>Jisoo's PC"]
```

A few things are worth knowing.

- **A relaying server becomes a client on the next leg.** `smtp.vendor.example` is a server when it accepts mail from the PC, but when it passes the message to the MX it opens the connection as an SMTP client. In packets, the same IP answers on port 25 at one point and connects from a high port to port 25 at another.
- **DNS decides the MX.** The sending MTA looks up the MX record for the domain in the recipient's address (`corp.example`) to pick a server to connect to. With several MX records it follows the preference (lower number first), and spreads load across records of equal preference. During an investigation you can use MX records to check "if this message had taken the normal path, which server should it have come in through?"
- **The final leg on the receiving side isn't SMTP.** Users read their mail over other protocols such as POP3, IMAP, Exchange's MAPI (over HTTP) or webmail (HTTPS). An SMTP capture shows you as far as "it landed in the mailbox", not "the user opened it".
- **Webmail goes out over SMTP too.** The user writes in a browser (HTTPS), but from the moment the webmail server takes the message, it moves by SMTP.

## 4. Ports { #ports }

| Port | Use | Notes |
| --- | --- | --- |
| TCP 25 | Server-to-server relay (MTA→MTA, MTA→MX) | Starts in plaintext, can be upgraded to encryption with `STARTTLS` (lesson 4.2) |
| TCP 587 | MUA → MSA submission | Usually requires a login (SMTP AUTH), uses `STARTTLS` |
| TCP 465 | MUA → MSA submission, TLS from the first byte | See the **[Supplement]** below |
| TCP 110 / 995 | POP3 / POP3 over TLS | Fetching mail from a mailbox |
| TCP 143 / 993 | IMAP / IMAP over TLS | Reading mail in a mailbox |

Older explanations introduced port 465 like this: "For a while TCP/465 was used for SMTP wrapped in SSL/TLS, but this has been deprecated in favour of `STARTTLS` on port 25 or 587." Port 465 really was registered briefly as `smtps` in the late 1990s and then revoked, so for a long time it was seen as "unofficial and on its way out".

!!! info "[Supplement] Port 465 is a standard again (checked: 2026-12-10)"
    RFC 8314, published in 2018, reassigned port 465 to the **"submissions" service for mail submission**. TLS starts as soon as the connection opens (implicit TLS), and the RFC says mail programs should connect this way **in preference to** the cleartext port. During the transition, though, it says clients and servers should support **both** `STARTTLS` on 587 and implicit TLS on 465, and that when implemented properly there's no significant difference in security between them. So a port 465 connection in your organisation's capture today may well be **perfectly normal mail submission**, not "an old setting". Server-to-server traffic (port 25), on the other hand, still defaults to `STARTTLS`. Source: [RFC 8314](https://www.rfc-editor.org/rfc/rfc8314) sections 1, 3.3 and 7.3.

What this means for an investigation: port 25 connections show **which server talked to your MX (or someone else's)**, and 587/465 connections show **which PC or app handed mail to a mail server**. If an internal PC connects straight to port 25 on outside servers, suspect a spam bot or malware before a legitimate mail program. That's why many organisations and ISPs block outbound port 25 from ordinary PCs.

## 5. The envelope and the letter { #envelope-and-letter }

When mail is sent by SMTP, **two layers of information** change hands.

- **The envelope.** The addresses written in the SMTP commands `MAIL FROM:<...>` and `RCPT TO:<...>`. Servers use these to decide where to send the message and who to notify if delivery fails. On the receiving end, the envelope sender usually survives as the `Return-Path:` header.
- **The letter (the message).** What's sent after the `DATA` command. This holds headers such as `From:`, `To:`, `Subject:` and `Date:`, plus the body, and it's what people see in their mail program.

The two layers are **independent**. Someone who's in the envelope's `RCPT TO` but not in the letter's `To:`/`Cc:` is a blind carbon copy (Bcc) recipient. Likewise, SMTP itself doesn't care if the envelope `MAIL FROM` differs from the letter's `From:`, and there are plenty of legitimate cases where they do, such as mailing lists and bulk-sending services. So whenever you say who "the sender" was, always spell out **which sender you mean**.

The headers investigators lean on most are these.

| Header | Added by | Use in an investigation |
| --- | --- | --- |
| `From:`, `To:`, `Subject:`, `Date:` | The sender (MUA) | What the person saw. Can be made up entirely |
| `Reply-To:` | The sender | Where "Reply" goes. Often changed in impersonation emails |
| `Message-ID:` | The sender (or the first server if missing) | Unique per message. Finds the same message in server logs and other mailboxes. The domain after `@` hints at the sending system |
| `Received:` | **Every server it passes** | Path and times. Section 6 |
| `Return-Path:` | Whoever finally puts it in the mailbox | The envelope's `MAIL FROM` |
| `X-...` | Anyone | Spam scores, antivirus results, sender details added by webmail and so on. Format varies by server |
| `Authentication-Results:` | The receiving server | SPF, DKIM and DMARC check results. Section 9 |

## 6. Reading Received headers { #received }

Each time a server accepts a message, it adds one `Received:` line **at the top** (RFC 5321 section 4.4). So in the header, `Received:` lines run **newest at the top, oldest at the bottom**. To follow the path, read **from the bottom up**.

A single entry looks roughly like this.

```text
Received: from smtp.vendor.example (smtp.vendor.example [198.51.100.25])
        by mx1.corp.example (Postfix) with ESMTP id 00DFD9415F
        for <jkim@corp.example>; Thu, 10 Dec 2026 03:36:28 +0000 (UTC)
```

| Part | Meaning | Can you trust it? |
| --- | --- | --- |
| `from smtp.vendor.example` | The name the connecting side **gave for itself** in `EHLO`/`HELO` | Text the other side wrote. It can claim any name |
| `(smtp.vendor.example [198.51.100.25])` | The IP of the connection the receiving server **saw directly**, and the name it got from a reverse (PTR) lookup of that IP. `unknown` if the lookup failed | The IP is trustworthy if you trust the server that wrote the line |
| `by mx1.corp.example (Postfix)` | The server that wrote this line | If that server is genuine |
| `with ESMTP` | The protocol used. `ESMTPS` means TLS, `ESMTPA` a login, `ESMTPSA` both (RFC 3848) | Same |
| `id 00DFD9415F` | That server's queue ID | **The key that links to the server log** |
| `for <jkim@corp.example>` | The envelope recipient | Can expose Bcc recipients |
| `; Thu, 10 Dec ... +0000` | When it was received by that server's clock, in **that server's time zone** | If the server's clock was right |

The exact layout inside the brackets varies between server software (Exchange, Exim and Gmail all differ a little). But the principle of recording "the name the other side gave" separately from "the IP I saw" is the same everywhere.

**Reading the times.** Each server writes the time in **its own time zone**. In the example above the MX uses `+0000` and the other two servers use `+0900`. To work out the time between hops, convert everything to UTC first. If time **runs backwards** anywhere after conversion, either a server's clock was wrong or that line was forged (you'll see this in section 7). And if one hop took tens of minutes, the message may have sat in that server's queue (waiting to retry because the next server didn't answer), or processing such as spam scanning may have taken a long time.

**How far to trust it.** It all comes down to one sentence. **"Trust only the lines written by servers you trust, and only as far as the IP those servers saw directly."** The `[IP]` in the line your own MX wrote is an address your server saw on a TCP connection, so you can trust it. **Every line below that is text sent by whoever owns that IP.** If the owner is the supplier's legitimate mail server, the lines below are generally reliable, but if it's an attacker's server, the lines below could say anything.

## 7. A small example: one genuine message and one forged message { #lab }

Let's build the situation from section 1. Three Postfix instances run on loopback addresses. First, a **genuine message** is sent from the supplier's PC through the supplier's mail server; then a **forged message** is sent **straight** to our MX from the outside address `192.0.2.66`. In the forged message, the attacker has pre-loaded a `Received:` line that makes it look as if it passed through the supplier's server.

??? example "Setup script (up.sh: start three Postfix instances)"
    ```sh
    #!/bin/sh
    # 3 Postfix instances on loopback aliases
    set -e
    for a in 10.20.0.15 198.51.100.25 203.0.113.25 10.10.1.40 192.0.2.66; do ip addr add $a/32 dev lo 2>/dev/null || true; done
    # reverse lookups come from /etc/hosts; 192.0.2.66 deliberately has no name
    grep -q vendor.example /etc/hosts || cat >> /etc/hosts <<H
    10.20.0.15 pc15.vendor.example
    198.51.100.25 smtp.vendor.example
    203.0.113.25 mx1.corp.example
    10.10.1.40 mbx.corp.example
    H
    mk() { # name ip hostname extra
      d=/tmp/p4/41/$1; mkdir -p $d/etc $d/spool $d/data $d/log
      cp /etc/postfix/master.cf $d/etc/master.cf
      cat > $d/etc/main.cf <<M
    compatibility_level = 3.6
    config_directory = $d/etc
    queue_directory = $d/spool
    data_directory = $d/data
    myhostname = $3
    mydomain = ${3#*.}
    inet_interfaces = $2
    inet_protocols = ipv4
    smtp_bind_address = $2
    maillog_file = $d/log/maillog
    maillog_file_prefixes = /tmp
    mynetworks = 127.0.0.0/8 10.0.0.0/8 198.51.100.0/24
    smtpd_banner = \$myhostname ESMTP
    smtp_dns_support_level = disabled
    smtp_tls_security_level = none
    smtpd_tls_security_level = none
    alias_maps =
    alias_database =
    local_recipient_maps =
    mydestination =
    $4
    M
      sed -i 's/^#\?postlog .*//' $d/etc/master.cf
      echo 'postlog   unix-dgram n  -       n       -       1       postlogd' >> $d/etc/master.cf
      postconf -c $d/etc -F "*/*/chroot = n"
      postfix -c $d/etc check
    }
    # the vendor's submission/outbound server
    mk pf1 198.51.100.25 smtp.vendor.example "relayhost = [203.0.113.25]:25"
    sed -i 's/^#submission inet n       -       y       -       -       smtpd/submission inet n       -       y       -       -       smtpd/' /tmp/p4/41/pf1/etc/master.cf
    # corp's MX (gateway)
    mk pf2 203.0.113.25 mx1.corp.example "relay_domains = corp.example
    transport_maps = inline:{ corp.example=smtp:[10.10.1.40]:25 }
    smtpd_relay_restrictions = permit_mynetworks, reject_unauth_destination"
    # corp's internal mailbox server
    mkdir -p /tmp/p4/41/mail
    mk pf3 10.10.1.40 mbx.corp.example "virtual_mailbox_domains = corp.example
    virtual_mailbox_base = /tmp/p4/41/mail
    virtual_mailbox_maps = inline:{ jkim@corp.example=jkim/ }
    virtual_uid_maps = static:65534
    virtual_gid_maps = static:65534"
    chown -R nobody /tmp/p4/41/mail
    for i in 1 2 3; do chown -R postfix /tmp/p4/41/pf$i/data; postfix -c /tmp/p4/41/pf$i/etc set-permissions >/dev/null 2>&1 || true; done
    # each organisation's server keeps its own time zone
    TZ=Asia/Seoul postfix -c /tmp/p4/41/pf1/etc start
    TZ=UTC postfix -c /tmp/p4/41/pf2/etc start
    TZ=Asia/Seoul postfix -c /tmp/p4/41/pf3/etc start
    ```

??? example "Sending script (mk41.sh)"
    ```sh
    #!/bin/sh
    # one genuine message and one forged message to jkim@corp.example
    set -e
    W=/tmp/p4/41
    rm -rf $W/mail/jkim; rm -f $W/mail.pcap
    dumpcap -q -i lo -f "tcp port 25 or tcp port 587" -w $W/mail.pcap >/dev/null 2>&1 &
    CAP=$!; sleep 2

    # 1) genuine: vendor PC -> vendor submission server (587) -> corp MX -> mailbox server
    NOW=$(TZ=Asia/Seoul date -R)
    cat > $W/genuine.eml <<M
    Date: $NOW
    From: Jihyun Park <jhpark@vendor.example>
    To: Jisoo Kim <jkim@corp.example>
    Subject: Q3 price list
    Message-ID: <q3-$(date +%s)@pc15.vendor.example>

    Hi Jisoo, the Q3 price list is up on the portal as usual.
    Regards, Jihyun
    M
    swaks -4 -S --server 198.51.100.25 --port 587 --local-interface 10.20.0.15 \
      --helo pc15.vendor.example --from jhpark@vendor.example --to jkim@corp.example \
      --data @$W/genuine.eml
    sleep 20

    # 2) forged: an outside host talks straight to the corp MX and pretends to be the vendor
    FAKE=$(TZ=Asia/Seoul date -R -d '+3 min')     # forged hop time, written by the sender
    NOW=$(TZ=Asia/Seoul date -R -d '-1 min')
    cat > $W/forged.eml <<M
    Received: from pc15.vendor.example (pc15.vendor.example [10.20.0.15])
    	by smtp.vendor.example (Postfix) with ESMTP id 7A1C094150
    	for <jkim@corp.example>; $FAKE (KST)
    Date: $NOW
    From: Jihyun Park <jhpark@vendor.example>
    Reply-To: Jihyun Park <jhpark.accounts@example.net>
    To: Jisoo Kim <jkim@corp.example>
    Subject: Re: Q3 price list - updated bank details
    Message-ID: <$(date +%s).4411@mail.example.net>

    Hi Jisoo, please note our bank account has changed from this month.
    Please use the details below for the Q3 invoice.
    M
    swaks -4 -S --server 203.0.113.25 --port 25 --local-interface 192.0.2.66 \
      --helo smtp.vendor.example --from jhpark@vendor.example --to jkim@corp.example \
      --data @$W/forged.eml
    sleep 3; kill $CAP
    ```

### 7.1 The two messages in the mailbox { #two-messages }

**(Lab output)** Here's the genuine message as stored in Jisoo's mailbox.

```text
Return-Path: <jhpark@vendor.example>
X-Original-To: jkim@corp.example
Delivered-To: jkim@corp.example
Received: from mx1.corp.example (mx1.corp.example [203.0.113.25])
	by mbx.corp.example (Postfix) with ESMTP id 0149D9415E
	for <jkim@corp.example>; Thu, 10 Dec 2026 12:36:28 +0900 (KST)
Received: from smtp.vendor.example (smtp.vendor.example [198.51.100.25])
	by mx1.corp.example (Postfix) with ESMTP id 00DFD9415F
	for <jkim@corp.example>; Thu, 10 Dec 2026 03:36:28 +0000 (UTC)
Received: from pc15.vendor.example (pc15.vendor.example [10.20.0.15])
	by smtp.vendor.example (Postfix) with ESMTP id 006909415E
	for <jkim@corp.example>; Thu, 10 Dec 2026 12:36:28 +0900 (KST)
Date: Thu, 10 Dec 2026 12:36:27 +0900
From: Jihyun Park <jhpark@vendor.example>
To: Jisoo Kim <jkim@corp.example>
Subject: Q3 price list
Message-ID: <q3-1796873787@pc15.vendor.example>

Hi Jisoo, the Q3 price list is up on the portal as usual.
Regards, Jihyun
```

Read from the bottom up, it follows Figure 1 exactly: PC (`10.20.0.15`) → supplier's server → our MX → mailbox server. The headers the sending PC added (from `Date:` down through the body) are unchanged across all three servers; the servers added `Received:` lines on top, and the last server added `Return-Path:` and `Delivered-To:`. Notice too that the bottom line still carries **the sending PC's private IP**. Many mail services strip or mask this line, but when it's there it tells you which PC inside the other organisation sent the message.

**(Lab output)** And here's the forged message.

```text
Return-Path: <jhpark@vendor.example>
X-Original-To: jkim@corp.example
Delivered-To: jkim@corp.example
Received: from mx1.corp.example (mx1.corp.example [203.0.113.25])
	by mbx.corp.example (Postfix) with ESMTP id 10E8194164
	for <jkim@corp.example>; Thu, 10 Dec 2026 12:36:48 +0900 (KST)
Received: from smtp.vendor.example (unknown [192.0.2.66])
	by mx1.corp.example (Postfix) with ESMTP id 0FDF09414F
	for <jkim@corp.example>; Thu, 10 Dec 2026 03:36:48 +0000 (UTC)
Received: from pc15.vendor.example (pc15.vendor.example [10.20.0.15])
	by smtp.vendor.example (Postfix) with ESMTP id 7A1C094150
	for <jkim@corp.example>; Thu, 10 Dec 2026 12:39:48 +0900 (KST)
Date: Thu, 10 Dec 2026 12:35:48 +0900
From: Jihyun Park <jhpark@vendor.example>
Reply-To: Jihyun Park <jhpark.accounts@example.net>
To: Jisoo Kim <jkim@corp.example>
Subject: Re: Q3 price list - updated bank details
Message-ID: <1796873808.4411@mail.example.net>

Hi Jisoo, please note our bank account has changed from this month.
Please use the details below for the Q3 invoice.
```

In a mail program, both messages show up as "Jihyun Park &lt;jhpark@vendor.example&gt;". The envelope (`Return-Path:`) is the same too. The differences are inside the headers.

1. **The line our MX wrote (second from the top).** The other side **claimed** `EHLO smtp.vendor.example`, but the IP our MX saw directly is `192.0.2.66`, and the reverse lookup says `unknown`. In the genuine message, the same spot read `smtp.vendor.example [198.51.100.25]`. Our own server wrote this line, so we can trust it. This is the **trust boundary**.
2. **The line below it.** It looks as if the message passed through the supplier's server, but it was "sent" by `192.0.2.66`. It's below the trust boundary, so it isn't used as evidence. The time is off too (section 7.2).
3. **`Reply-To:`.** Replies go to a different address at `example.net`. A classic pattern in bank-detail-change scams.
4. **`Message-ID:`.** It's `mail.example.net`, not the sender's domain. The genuine message used the supplier PC's name. This alone doesn't prove forgery (bulk-sending services use other domains too), but it carries weight alongside the other clues.

### 7.2 Lining the times up in UTC { #hop-times }

Here's a small script that reads the `Received:` lines from the bottom up, converts them to UTC and shows the gap between hops.

```python
#!/usr/bin/env python3
"""Print the Received: chain of a message oldest-first, with UTC times and the gap to the next hop."""
import sys, re
from email import policy
from email.parser import BytesParser
from email.utils import parsedate_to_datetime
from datetime import timezone

msg = BytesParser(policy=policy.compat32).parse(open(sys.argv[1], 'rb'))
hops = []
for h in reversed(msg.get_all('Received', [])):       # added at the top -> read from the bottom
    h = ' '.join(h.split())
    body, _, date = h.rpartition(';')
    frm = re.search(r'from (\S+) \(([^)]*)\)', body)
    by = re.search(r'by (\S+)', body)
    t = parsedate_to_datetime(date.strip()).astimezone(timezone.utc)
    hops.append((t, frm.groups() if frm else ('-', '-'), by.group(1) if by else '-'))
prev = None
for i, (t, (helo, peer), by) in enumerate(hops, 1):
    gap = '' if prev is None else f'{(t - prev).total_seconds():+.0f}s'
    print(f'{i}. {t:%Y-%m-%d %H:%M:%S}Z {gap:>6}  by {by:<22} from {helo} ({peer})')
    prev = t
```

**(Lab output)** The genuine message, then the forged one.

```text
$ python3 -I hops.py genuine-delivered.eml
1. 2026-12-10 03:36:28Z         by smtp.vendor.example    from pc15.vendor.example (pc15.vendor.example [10.20.0.15])
2. 2026-12-10 03:36:28Z    +0s  by mx1.corp.example       from smtp.vendor.example (smtp.vendor.example [198.51.100.25])
3. 2026-12-10 03:36:28Z    +0s  by mbx.corp.example       from mx1.corp.example (mx1.corp.example [203.0.113.25])

$ python3 -I hops.py forged-delivered.eml
1. 2026-12-10 03:39:48Z         by smtp.vendor.example    from pc15.vendor.example (pc15.vendor.example [10.20.0.15])
2. 2026-12-10 03:36:48Z  -180s  by mx1.corp.example       from smtp.vendor.example (unknown [192.0.2.66])
3. 2026-12-10 03:36:48Z    +0s  by mbx.corp.example       from mx1.corp.example (mx1.corp.example [203.0.113.25])
```

With `+0900` and `+0000` mixed together it's hard to spot by eye, but once everything is in UTC, the forged message's first hop is **three minutes later** than the time our MX received it. That would mean the message reached our MX before it had even passed through the supplier's server, so that line can't be true. Real forgeries often aren't this sloppy about times, so matching times don't make a message genuine. Treat it as **mismatched times: strong clue; matching times: reserve judgement**.

### 7.3 Linking to the server log { #server-logs }

The `id` in a `Received:` line is that server's queue ID. Search our MX's log for it and you'll find the records for the same message.

**(Lab output)** Lines from the MX (`mx1.corp.example`, UTC) log found using the two messages' queue IDs.

```text
Dec 10 03:36:28 mx1 postfix/smtpd[3620]: 00DFD9415F: client=smtp.vendor.example[198.51.100.25]
Dec 10 03:36:28 mx1 postfix/cleanup[3622]: 00DFD9415F: message-id=<q3-1796873787@pc15.vendor.example>
Dec 10 03:36:28 mx1 postfix/qmgr[3533]: 00DFD9415F: from=<jhpark@vendor.example>, size=662, nrcpt=1 (queue active)
Dec 10 03:36:28 mx1 postfix/smtp[3623]: 00DFD9415F: to=<jkim@corp.example>, relay=10.10.1.40[10.10.1.40]:25, delay=0, delays=0/0/0/0, dsn=2.0.0, status=sent (250 2.0.0 Ok: queued as 0149D9415E)
Dec 10 03:36:48 mx1 postfix/smtpd[3620]: 0FDF09414F: client=unknown[192.0.2.66]
Dec 10 03:36:48 mx1 postfix/cleanup[3622]: 0FDF09414F: message-id=<1796873808.4411@mail.example.net>
Dec 10 03:36:48 mx1 postfix/qmgr[3533]: 0FDF09414F: from=<jhpark@vendor.example>, size=769, nrcpt=1 (queue active)
Dec 10 03:36:48 mx1 postfix/smtp[3623]: 0FDF09414F: to=<jkim@corp.example>, relay=10.10.1.40[10.10.1.40]:25, delay=0.01, delays=0/0/0/0, dsn=2.0.0, status=sent (250 2.0.0 Ok: queued as 10E8194164)
```

The log is a second piece of evidence, independent of the message in the mailbox. Even if the user deletes the email, the log keeps the connecting IP, the envelope addresses, the `Message-ID`, and the hand-off to the next server (`queued as 10E8194164`, the mailbox server's ID). Queue IDs change at every server, so when you're tracing the same message across servers, use the **`Message-ID`** and the **`queued as`** ID as the keys. In Exchange or Microsoft 365, message trace plays the same role.

### 7.4 Seeing it in the packets { #packets }

If you can capture even one leg of the mail path, then for that leg you can look at **the connection itself rather than the headers**.

**(Lab output)** Just the SMTP commands (times in UTC).

```text
$ tshark -r mail.pcap -Y 'smtp.req.command' -T fields \
    -e frame.time -e ip.src -e ip.dst -e tcp.dstport -e smtp.req.command -e smtp.req.parameter
Dec 10, 2026 03:36:28.001122288 UTC 10.20.0.15 198.51.100.25 587 EHLO pc15.vendor.example
Dec 10, 2026 03:36:28.001275061 UTC 10.20.0.15 198.51.100.25 587 MAIL FROM:<jhpark@vendor.example>
Dec 10, 2026 03:36:28.001370814 UTC 10.20.0.15 198.51.100.25 587 RCPT TO:<jkim@corp.example>
Dec 10, 2026 03:36:28.002088470 UTC 10.20.0.15 198.51.100.25 587 DATA
Dec 10, 2026 03:36:28.002687727 UTC 10.20.0.15 198.51.100.25 587 QUIT
Dec 10, 2026 03:36:28.003325097 UTC 198.51.100.25 203.0.113.25 25 EHLO smtp.vendor.example
Dec 10, 2026 03:36:28.003421713 UTC 198.51.100.25 203.0.113.25 25 MAIL,RCPT,DATA FROM:<jhpark@vendor.example> SIZE=466,TO:<jkim@corp.example> ORCPT=rfc822;jkim@corp.example
Dec 10, 2026 03:36:28.003707741 UTC 198.51.100.25 203.0.113.25 25 QUIT
Dec 10, 2026 03:36:28.005058593 UTC 203.0.113.25 10.10.1.40 25 EHLO mx1.corp.example
Dec 10, 2026 03:36:28.005128508 UTC 203.0.113.25 10.10.1.40 25 MAIL,RCPT,DATA FROM:<jhpark@vendor.example> SIZE=662,TO:<jkim@corp.example> ORCPT=rfc822;jkim@corp.example
Dec 10, 2026 03:36:28.005413143 UTC 203.0.113.25 10.10.1.40 25 QUIT
Dec 10, 2026 03:36:48.063994303 UTC 192.0.2.66 203.0.113.25 25 EHLO smtp.vendor.example
Dec 10, 2026 03:36:48.064173780 UTC 192.0.2.66 203.0.113.25 25 MAIL FROM:<jhpark@vendor.example>
Dec 10, 2026 03:36:48.064287980 UTC 192.0.2.66 203.0.113.25 25 RCPT TO:<jkim@corp.example>
Dec 10, 2026 03:36:48.065753523 UTC 192.0.2.66 203.0.113.25 25 DATA
Dec 10, 2026 03:36:48.068241436 UTC 192.0.2.66 203.0.113.25 25 QUIT
Dec 10, 2026 03:36:48.068718816 UTC 203.0.113.25 10.10.1.40 25 EHLO mx1.corp.example
Dec 10, 2026 03:36:48.068797988 UTC 203.0.113.25 10.10.1.40 25 MAIL,RCPT,DATA FROM:<jhpark@vendor.example> SIZE=769,TO:<jkim@corp.example> ORCPT=rfc822;jkim@corp.example
Dec 10, 2026 03:36:48.070007803 UTC 203.0.113.25 10.10.1.40 25 QUIT
```

For the forged message you can see plainly that `192.0.2.66` connected **directly to port 25 on our MX** and said `EHLO smtp.vendor.example`. Also notice that on the legs between Postfix servers, `MAIL`, `RCPT` and `DATA` are bundled into one packet. The server advertised the `PIPELINING` extension, so the client sent the commands together without waiting for each reply. Write a filter that assumes one command per packet and you can miss connections like these (more in lesson 4.2).

**(Lab output)** Wireshark's message dissector (`imf`, Internet Message Format) reads the headers inside `DATA` as well (the tab-separated output has only been lined up into columns).

```text
$ tshark -r mail.pcap -Y imf -T fields -e ip.src -e ip.dst -e imf.from -e imf.reply_to -e imf.subject
10.20.0.15     198.51.100.25  Jihyun Park <jhpark@vendor.example>                                              Q3 price list
198.51.100.25  203.0.113.25   Jihyun Park <jhpark@vendor.example>                                              Q3 price list
203.0.113.25   10.10.1.40     Jihyun Park <jhpark@vendor.example>                                              Q3 price list
192.0.2.66     203.0.113.25   Jihyun Park <jhpark@vendor.example>  Jihyun Park <jhpark.accounts@example.net>  Re: Q3 price list - updated bank details
203.0.113.25   10.10.1.40     Jihyun Park <jhpark@vendor.example>  Jihyun Park <jhpark.accounts@example.net>  Re: Q3 price list - updated bank details
```

The same message shows up once per leg. Depending on where you capture, **the same message can be counted more than once**, just as you saw with flows (lesson 3.6). When counting messages, group them by `Message-ID`.

## 8. Interpreting it in a real investigation { #in-practice }

- **Find the trust boundary first.** Work down the `Received:` lines of the message from the top and find **the last line written by your own organisation's server** (usually the line from the MX or the email security gateway). The `[IP]` in that line is whoever handed you this message. The first question is: "Is that IP a legitimate mail server for the sender's domain?" Compare it against the MX records, the SPF record (section 9), and the same line in earlier mail from that supplier.
- **What forged lines tend to look like.** Time running backwards; a different layout from the other lines (lines from the same server software should look alike); a reverse lookup of `unknown` paired with a well-known domain in `EHLO`; time zone offsets that don't fit where the server is; or a first line identical to the one in a copy someone else received (if even the queue ID and time match, it may have been copied and pasted).
- **Webmail and the big providers.** Services such as Gmail and Outlook.com don't record the sender's PC IP, or record it only in encrypted form. Finding the sending PC then means asking the provider through legal process.
- **Use header analysers offline.** When there are many `Received:` lines, tools such as Google Admin Toolbox's Messageheader or Microsoft's Message Header Analyzer lay out the delay per hop in a table, which is handy. But headers contain staff addresses and internal server names and IPs verbatim. Pasting case material into an outside web service sends that information out, so check your organisation's rules, and where possible use a tool **you run yourself**, like the script in section 7.2. Some mail services put the sender's IP in an extension header such as `X-Originating-IP` or as an encoded value, so look over those `X-` headers too.
- **Servers along the way can change headers too.** Email security gateways rewrite links (URL rewriting), add `[External]` to subjects or swap out attachments. The message in the inbox can differ from the packets captured in front of the gateway, so note which point the message came from.
- **Wording in the report.** Not "Jihyun Park sent it", but "a message with `jhpark@vendor.example` in `From:` was delivered directly to our MX from `192.0.2.66`, and this IP could not be confirmed as a mail server for `vendor.example`". Always say **which value, written by whom**.

## 9. Supplement as of 2026 { #updates-2026 }

!!! info "[Supplement] SPF, DKIM, DMARC and Authentication-Results (checked: 2026-12-10)"
    Three mechanisms exist so the receiving server can filter out forged mail itself. The servers in this lab deliberately had them switched off.

    - **SPF** (RFC 7208): the domain owner publishes in DNS "our mail only leaves from these IPs". The receiving server compares **the envelope `MAIL FROM` domain** with the connecting IP. The forged message in section 7 would have failed, because `192.0.2.66` isn't in `vendor.example`'s SPF record.
    - **DKIM** (RFC 6376): the sending server signs the headers and part of the body (`DKIM-Signature:`) and publishes the public key in DNS. If the content was changed in transit, or the sender didn't have the signing key, verification fails.
    - **DMARC**: checks whether **the `From:` domain** people see matches (aligns with) a domain verified by SPF or DKIM, and the domain owner sets what to do on failure (none, quarantine, reject). It was originally RFC 7489 (2015, informational); in May 2026 **RFC 9989** was published on the standards track and replaced RFC 7489.

    The receiving server records the result in an `Authentication-Results:` header (RFC 8601), for example `Authentication-Results: mx1.corp.example; spf=fail smtp.mailfrom=vendor.example; dkim=none; dmarc=fail header.from=vendor.example`. This header follows the rule from section 6 as well: **trust only the ones your own servers wrote** (a sender can pre-load fake results). Messages that pass through servers that modify them, such as mailing lists, tend to break DKIM, so **ARC** (RFC 8617), where intermediate servers sign and pass on earlier verification results, is also used.

!!! info "[Supplement] Sender requirements at the big mail providers (checked: 2026-12-10)"
    - **Gmail**: since 1 February 2024, everyone sending to personal Gmail accounts needs SPF or DKIM, valid forward and reverse DNS, and TLS for transmission. Senders of 5,000 or more messages a day need both SPF and DKIM, DMARC (a policy of none is fine), `From:` domain alignment and one-click unsubscribe.
    - **Outlook.com** (hotmail.com, live.com, outlook.com): domains sending more than 5,000 messages a day need SPF, DKIM and DMARC (at least p=none, aligned), and Microsoft said that from 5 May 2025 non-compliant mail would be **rejected** with a `550 5.7.515` error.

    What this means for an investigation: forged mail to the big providers is much more likely to be filtered than it used to be. So attackers have shifted towards registering **lookalike domains** (say, `vendor-example.com`) with SPF and DKIM set up properly, or **taking over the supplier's real account** and sending from that. Mail like this passes every check, so don't relax just because `Authentication-Results:` says pass. Look at the domain's registration date (WHOIS), a sending IP that's different from usual, and a `Reply-To:` that's different from usual, all together.

## 10. Summary { #summary }

- Mail passes MUA → MSA → (MTA …) → MX → MDA, and from the MDA to the user's MUA it uses protocols other than SMTP (POP3, IMAP, MAPI, HTTPS). A relaying server becomes a client on the next leg.
- Port 25 is for server-to-server traffic; 587 and 465 are for submission. **[Supplement]** Since RFC 8314 (2018), 465 is an official submission port and implicit TLS is recommended for mail programs.
- The envelope (`MAIL FROM`, `RCPT TO`) and the letter (`From:`, `To:`) are independent. Bcc recipients exist only on the envelope.
- `Received:` lines are added at the top by each server, so read them from the bottom up and compare times in UTC. Within a line, the name after `from` is what the other side claimed; the `[IP]` in brackets is what the receiving server saw.
- Trust **only the lines your own servers wrote, and only as far as the IP in them**. Everything below is text sent by whoever owns that IP.
- Use the header's `id`, the `Message-ID` and `queued as` to link to server logs, and if you have a capture, confirm with the connection itself.

## Review questions { #review }

**Question 1. (Reading order)** A message has `Received:` lines A, B, C, D from the top down. Which line records the first server the message passed through, and where does the line your MX wrote usually sit?

??? success "Answer and explanation"
    Servers add `Received:` at the top, so **the oldest record is D, at the bottom**. The line your MX wrote sits **just below** the lines written by servers inside your organisation; in other words, working down from the top, it's the first line with an IP outside your organisation in the `[ ]`. If A is the mailbox server and B is the MX, for example, the `[IP]` in B is whoever handed this message to you.

**Question 2. (Values you can trust)** The line your MX wrote reads `Received: from mail.bank.example (unknown [192.0.2.200]) by mx1.corp.example ...`. A colleague says "it came from the bank's mail server". How do you respond?

??? success "Answer and explanation"
    `mail.bank.example` is only the name the other side **gave for itself** in `EHLO`. What your MX actually saw was the IP `192.0.2.200`, and its reverse lookup was `unknown` (no name). Until you check whether this IP matches `bank.example`'s MX and SPF records, or the IPs the bank's mail has usually come from, you can't say it came from the bank's mail server. In the report, write: "delivered from `192.0.2.200`, which introduced itself as `mail.bank.example`".

**Question 3. (Time)** The first line from the bottom has the time `Mon, 7 Dec 2026 09:10:05 +0900`, and the second line (your MX) has `Mon, 7 Dec 2026 00:52:40 +0000`. What's odd?

??? success "Answer and explanation"
    In UTC the first line is **00:10:05Z** and your MX is **00:52:40Z**. Time doesn't run backwards, but it took **more than 42 minutes** to get from the first server to your MX. The message may have sat in the first server's queue (retries), the first server's clock may have been wrong, or the first line may be forged. The first line is below the trust boundary, so the next step is to compare it with the time gaps in other messages from the same sender that day and to ask the other organisation to check. "The time looks odd" alone doesn't let you call it forged.

**Question 4. (Bcc)** The same phishing email is in the mailbox of an employee who isn't in the recipient list (`To:`, `Cc:`). How did that happen? Where can you check?

??? success "Answer and explanation"
    Most likely the employee was only in the envelope's `RCPT TO`, i.e. a **blind carbon copy (Bcc)**, because the letter (`To:`, `Cc:`) and the envelope are independent. Look at `Received: ... for <that employee's address>` or `Delivered-To:` in the copy in their mailbox, and gather the `to=` lines for the same `Message-ID` in the MX log to build **the full list of people** who received it. If you have packets, the `RCPT TO` commands on that connection give the same list. This is an essential step for counting "who got it" without gaps in a phishing investigation.

**Question 5. (Forged authentication results)** Down near the bottom of a received message's header there's `Authentication-Results: mx.vendor.example; spf=pass; dkim=pass; dmarc=pass`. There's no `Authentication-Results:` written by your MX. Can you say "it passed every check, so it's genuine"?

??? success "Answer and explanation"
    No. That line sits **below** the trust boundary and wasn't written by your server. The sender may have written it in beforehand. Check whether your MX or email security gateway is configured to verify SPF, DKIM and DMARC, and if it is, look only at the results **your server wrote**. If your server doesn't check, you can still verify directly now: SPF from the connecting IP and DNS, DKIM from the signature and public key (but note that the DNS records may have changed since). And passing authentication only means "it came out of that domain's servers"; it doesn't mean the mail isn't from a lookalike domain or a compromised account (section 9).

**Question 6. (Ports)** Flow records show internal PC `10.10.6.31` connecting to TCP 25 on many external IPs, thousands of times a day. The company uses Microsoft 365 for mail. What do you suspect, and what do you check?

??? success "Answer and explanation"
    A legitimate mail program sends through the submission server the company specifies (with Microsoft 365, MAPI/EWS over HTTPS, or 587/465 submission); it doesn't connect straight to port 25 on lots of external servers. Suspect **a spam bot or mass-mailing malware** first. Check: whether the destinations are MX servers for various domains (reverse lookups, MX records); the processes on the PC (which program connected to port 25); whether the perimeter firewall blocked port 25 (if so, you'll see attempts but almost no data); and, if possible, capture one connection to look at `MAIL FROM`/`RCPT TO` and the body.

## References { #references }

- Tools used in the working environment: Postfix 3.8.6, swaks 20240103.0, dumpcap and tshark 4.2.2, the Python 3.13 `email` library. Output was produced around midday on 2026-12-10 (KST).
- RFC 5321, [Simple Mail Transfer Protocol](https://www.rfc-editor.org/rfc/rfc5321) (section 4.4, trace information). RFC 5322, [Internet Message Format](https://www.rfc-editor.org/rfc/rfc5322). RFC 3848, [ESMTP and LMTP Transmission Types Registration](https://www.rfc-editor.org/rfc/rfc3848) (`ESMTPS`, `ESMTPA`, `ESMTPSA`). Checked: 2026-12-10.
- RFC 8314, [Cleartext Considered Obsolete: Use of TLS for Email Submission and Access](https://www.rfc-editor.org/rfc/rfc8314). Checked: 2026-12-10.
- RFC 7208 [SPF](https://www.rfc-editor.org/rfc/rfc7208), RFC 6376 [DKIM](https://www.rfc-editor.org/rfc/rfc6376), RFC 9989 [DMARC](https://www.rfc-editor.org/rfc/rfc9989) (May 2026, replaces RFC 7489), RFC 8601 [Authentication-Results](https://www.rfc-editor.org/rfc/rfc8601), RFC 8617 [ARC](https://www.rfc-editor.org/rfc/rfc8617). Checked: 2026-12-10.
- Google, [Email sender guidelines](https://support.google.com/mail/answer/81126). Microsoft, [Strengthening Email Ecosystem: Outlook's New Requirements for High-Volume Senders](https://techcommunity.microsoft.com/blog/outlook/strengthening-email-ecosystem-outlook%E2%80%99s-new-requirements-for-high%E2%80%90volume-senders/4399730). Checked: 2026-12-10.
- Postfix, [postconf(5)](https://www.postfix.org/postconf.5.html), [Postfix logging](https://www.postfix.org/MAILLOG_README.html).
- In this series: [2.6 DNS structure](../part-2/dns-structure.md) (MX records), [2.7 DNS investigation](../part-2/dns-investigation.md), [3.6](../part-3/lab-merge-and-reduce.md) (the same record being counted twice).

!!! note "About this page"
    A personal study note, rewritten from a range of learning materials. The mail servers, messages and captures were built and run first-hand; the case, names and addresses are hypothetical.
