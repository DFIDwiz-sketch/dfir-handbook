---
title: "4.2 — Reading the SMTP dialogue: commands and replies, MIME attachments, authentication, STARTTLS"
tags:
  - training
  - network-forensics
  - email
  - smtp
---

# 4.2 — Reading the SMTP dialogue: commands and replies, MIME attachments, authentication, STARTTLS { #smtp-dialogue }

!!! abstract "Scope of this lesson"
    - The order of an SMTP dialogue: greeting (220) → `EHLO` and the extension list → envelope (`MAIL FROM`, `RCPT TO`) → `DATA` and the full stop → `QUIT`, plus the three-digit reply codes
    - **MIME**: how SMTP, built to carry English text only, carries attachments and non-Latin text (boundary strings, base64, quoted-printable, `=?utf-8?b?...?=`)
    - **SMTP authentication**: `LOGIN`, `PLAIN` and `OAUTHBEARER` are just encoding, not encryption
    - **STARTTLS**: switching the same connection to encryption part-way through, and how the features a server advertises change before and after
    - Standing up two submission servers, capturing four sessions, reading the credentials, and pulling attachments out and matching them by hash (tested)
    - [Caution] Why the filter `smtp.req.command == "STARTTLS"` **finds nothing** in tshark 4.2.2 (tested)
    - What Zeek's `smtp.log` and `files.log` record, and what they don't
    - **[Supplement]** MTA-STS and DANE, the timeline for retiring Basic auth for SMTP AUTH in Exchange Online, and research into STARTTLS implementation flaws

!!! note "Lab environment and notation"
    **(Lab output)** was produced in this working environment (Ubuntu 24.04) around midday on 2026-12-10 (KST). Two servers were run with Python's aiosmtpd 1.4.6 (one set up properly, one set up the old way), the client was `smtplib` from the Python 3.13 standard library, and the certificate was made with OpenSSL 3.0.13. Capture used dumpcap 4.2.2, and analysis used tshark 4.2.2 and Zeek 9.0.1 (the official Docker image). The case is **(Hypothetical)**, and every account, password and token was made up for practice.

## 1. Situation: an all-staff email I never sent { #situation }

**(Hypothetical)** An email titled "Please check the Q3 settlement statement" went out to all staff under the name of Younghee Han (`yhan@corp.example`) from the finance team. Opening the attached HTML file leads to an outside address dressed up as a login page. Younghee says she never sent it. The company mail server's log shows that the message didn't come in through the usual submission server (`smtp.corp.example`) but through an **old relay** (`relay-old.corp.example`) kept around for the multifunction printers' "scan to email" feature. Luckily, there's a capture taken in front of that server.

In lesson 4.1 you used headers to read **where a message had been**. This lesson reads **the dialogue itself** on a single leg: how to pull out of a capture who logged in with which account, what was attached, and from what point things are encrypted and out of sight.

## 2. How an SMTP dialogue is structured { #dialogue }

**Analogy: lodging registered post over the phone.** You ring up and the clerk answers "Such-and-such post office" (greeting). You say "This is so-and-so company, what services do you offer?" (EHLO). The clerk reels off the available services (the extension list), you give "the sender is this and the recipient is that" (the envelope), then say "I'll read out the contents now" (DATA) and read the letter to the end. To show you've finished you say "That's all" (a line with just a full stop), and the clerk gives you a receipt number (250 queued as …).

**Where the analogy breaks down.** Unlike on the phone, in SMTP **"that's all" is a single full stop**. So what happens if the body has a line that's just a full stop? The sender adds an extra full stop in front of that line, and the receiver strips one off (dot-stuffing, RFC 5321 section 4.5.2). If you pull a body straight out of packets and see lines starting with `..`, that's why.

**How it actually works.** Here is one session from this lesson's lab (the printer sending a scan), exactly as it happened. `C:` is the client and `S:` the server.

```text
S: 220 relay-old.corp.example Python SMTP 1.4.6
C: ehlo mfp7f.corp.example
S: 250-relay-old.corp.example
S: 250-SIZE 33554432
S: 250-8BITMIME
S: 250-SMTPUTF8
S: 250-AUTH LOGIN OAUTHBEARER PLAIN
S: 250 HELP
C: AUTH LOGIN c2Nhbi1tZnA=
S: 334 UGFzc3dvcmQA
C: c2NhbjEyMzQ=
S: 235 2.7.0 Authentication successful
C: mail from:<scan-mfp@corp.example> size=762
S: 250 OK
C: rcpt to:<yhan@corp.example>
S: 250 OK
C: data
S: 354 End data with <CR><LF>.<CR><LF>
C: (headers, blank line, body …)
C: .
S: 250 2.0.0 Ok: queued
C: quit
S: 221 Bye
```

| Stage | What happens | What to look for in an investigation |
| --- | --- | --- |
| Greeting `220` | The server speaks first, with its name and often **the software name and version** | Identifying the server software (here `Python SMTP 1.4.6`). Sometimes a lead for spotting an attacker's server |
| `EHLO`/`HELO` | The client gives its name. `EHLO` asks for the list of extensions | This is the name after `Received: from` in lesson 4.1. Just a self-introduction |
| Extension list `250-` | `SIZE`, `8BITMIME`, `SMTPUTF8`, `PIPELINING`, `STARTTLS`, `AUTH ...`, `CHUNKING` and so on | **Whether the list changes before and after encryption** (section 5), and which authentication methods are allowed |
| `AUTH` | Login (on submission servers) | Account name, success (`235`) or failure (`535`) |
| `MAIL FROM`, `RCPT TO` | The envelope. Several recipients means several `RCPT TO`s | The full list of actual recipients (including Bcc) |
| `DATA` → `354` → content → `.` | Headers and body, separated by a blank line (`0D 0A 0D 0A`) | The whole message. Attachments sit inside it as MIME (section 3) |
| `250 ... queued as` | The server accepted it, with a queue ID | The key that links to the server log |

**Reply codes.** The first digit tells you the gist. `2xx` success, `3xx` carry on (`334` next authentication step, `354` send the content), `4xx` temporary failure (try again later; greylisting uses this), `5xx` permanent failure (`535` authentication failed, `550` no such recipient or policy rejection). The three-part numbers such as `2.7.0` and `5.7.8` are enhanced status codes (RFC 3463); a `7` in the middle means security or policy.

**There's no guarantee of one command per packet.** As with the Postfix-to-Postfix dialogue in lesson 4.1, when a server advertises `PIPELINING` the client sends `MAIL`, `RCPT` and `DATA` all at once. And to a server that advertises `CHUNKING` (RFC 3030), a client can send `BDAT <size>` instead of `DATA` and send exactly that many bytes, with no terminating full-stop line. A home-grown script that "cuts the body at the full-stop line" gets those sessions wrong. Commands are case-insensitive too. The client above (Python's `smtplib`) sent `ehlo`, `mail` and `data` in lower case. Ignore case when you search for strings.

## 3. MIME: how attachments and non-Latin text get carried { #mime }

SMTP was originally built to carry **short texts in English characters (7-bit US-ASCII)**. PowerPoint files, photos and Korean weren't on the radar. So **MIME** (Multipurpose Internet Mail Extensions, RFC 2045–2049) was added later. There are three key ideas.

1. **Turning bytes into text (encoding).** Binary files are converted to **base64**. Three bytes become four characters drawn from 64 (letters, digits, `+` and `/`), so the size grows by about four-thirds. Bodies that are mostly text use **quoted-printable**, which converts only the non-ASCII bytes, as in `=EC=95=88`.
2. **Splitting with a boundary string.** The header `Content-Type: multipart/mixed; boundary="..."` gives a boundary string used only within this message. Each line in the body starting with `--boundary` begins a new part, and `--boundary--` ends the lot. Each part has **its own headers** (type, encoding, file name), a blank line, then the content.
3. **Non-ASCII characters in headers.** Korean in a subject or name is written as an **encoded-word** (RFC 2047) such as `=?utf-8?b?7ZWc7JiB7Z2s?=`. The shape is `=?charset?encoding?content?=`, where the encoding is `b` (base64) or `q` (a quoted-printable-like scheme).

    The character set isn't always UTF-8. Older mail programs and Western European mail often use `=?iso-8859-1?q?Caf=E9?=` (latin-1), and Korean mail commonly uses `=?euc-kr?b?...?=` or `=?ks_c_5601-1987?b?...?=`. Decode with the wrong character set and the text comes out garbled, so always use the one named in the header. To decode by hand, use Python's `email.header.decode_header()` or an offline copy of CyberChef (lesson 1.14), and don't paste case material into online decoders.

**(Lab output)** Here's the message from the section 1 incident as it arrived at the server.

```text
From: =?utf-8?b?7ZWc7JiB7Z2s?= <yhan@corp.example>
To: all-staff@corp.example
Subject: =?utf-8?b?M+u2hOq4sCDsoJXsgrAg64K07JetIO2ZleyduCDsmpTssq0=?=
Date: Thu, 10 Dec 2026 03:47:08 +0000
Message-ID: <179687442892.4266.3072025343616401782@corp.example>
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="===============1852256402590844750=="

--===============1852256402590844750==
Content-Type: text/plain; charset="utf-8"
Content-Transfer-Encoding: quoted-printable

=EC=95=88=EB=85=95=ED=95=98=EC=84=B8=EC=9A=94. =EC=B2=A8=EB=B6=80=ED=95=9C =
=EC=A0=95=EC=82=B0 =EB=82=B4=EC=97=AD=EC=9D=84 =EC=97=B4=EC=96=B4 =ED=99=95=
=EC=9D=B8=ED=95=B4 =EC=A3=BC=EC=84=B8=EC=9A=94.
=EC=9E=AC=EB=AC=B4=ED=8C=80 =ED=95=9C=EC=98=81=ED=9D=AC =EB=93=9C=EB=A6=BC

--===============1852256402590844750==
Content-Type: image/png
Content-Transfer-Encoding: base64
Content-Disposition: inline; filename="logo.png"
MIME-Version: 1.0

iVBORw0KGgoAAAANSUhEUgAAAAgAAAAICAIAAABLbSncAAAAEUlEQVR4nGM4ISeHFTEMLQkAkL9B
AbKfPiIAAAAASUVORK5CYII=

--===============1852256402590844750==
Content-Type: text/html
Content-Transfer-Encoding: base64
Content-Disposition: attachment; filename="Q3_statement.html"
MIME-Version: 1.0

PGh0bWw+PGJvZHk+PHA+UHJhY3RpY2UgZmlsZSBmb3IgbGVzc29uIDQuMi48L3A+PGEgaHJlZj0i
aHR0cHM6Ly9sb2dpbi5leGFtcGxlLm5ldC9jb3JwIj5WaWV3IHN0YXRlbWVudDwvYT48L2JvZHk+
PC9odG1sPgo=

--===============1852256402590844750==--
```

Not a word of it is readable by eye, but the structure is simple. There are three parts: the first is the body (quoted-printable), the second an image to be shown `inline`, and the third an HTML file marked `attachment`.

- **`Content-Disposition: inline`** asks the receiving program to **show it right there in the body** rather than as an icon. That matters if an attacker is targeting a flaw in an image-parsing library: the code can run from the preview alone, without the user clicking anything.
- **`multipart/alternative`** means "different versions of the same content". Usually a plain-text version and an HTML version travel together and the receiving program shows only one. It's a common reason automated extraction tools spit out two files with the same content (`.txt` and `.html`) (lesson 4.4).
- **The sender picks the file name.** `filename="Q3_statement.html"` is text that can say anything, and the extension can differ from the actual content. Once you've extracted a file, check what it really is with the `file` command or a hash.

!!! info "[Supplement] SMTPUTF8: UTF-8 as is, no encoding (checked: 2026-12-10)"
    The servers above advertised `SMTPUTF8` in their extension list (so did Postfix in lesson 4.1). With this extension from RFC 6531 (2012), UTF-8 characters can be sent in addresses and headers as is, without encoded-words, and internationalised addresses such as `한영희@회사.example` become possible. The client in this lab didn't use it, but if you see raw UTF-8 bytes in the headers in a capture, the session may have used this extension. When searching for strings, look for **both the encoded-word form and the raw UTF-8 form**.

## 4. SMTP authentication { #auth }

Mail servers once accepted and passed on mail from anyone. Once spammers used that (open relays) to push huge volumes of forged mail through other people's servers, **SMTP AUTH** was created in 1999 with RFC 2554, since replaced by RFC 4954. Today almost every submission server (587/465) requires a login.

There are several authentication methods (SASL mechanisms), and the server lists the ones it allows in a `250-AUTH ...` line.

| Method | What gets sent | What you see in packets |
| --- | --- | --- |
| `LOGIN` | The server asks "Username:" and "Password:" with `334` (in base64) and the client answers each in base64. The username can also be sent up front on the `AUTH LOGIN` line | The username and password **as is** (just decode the base64) |
| `PLAIN` | `authzid \0 username \0 password` in base64 on one line (RFC 4616) | Same |
| `OAUTHBEARER` | An access token issued by the mail service, in base64 (RFC 7628) | **The token as is**. Anyone holding it can send mail as that account |
| `CRAM-MD5`, `SCRAM-SHA-*` | A hash or proof computed from the server's challenge | The password isn't visible (though `CRAM-MD5` can be dictionary-attacked) |

**Encoding isn't encryption.** Anyone can reverse base64. That's why a properly configured server won't advertise `LOGIN` or `PLAIN` until TLS is up (section 5). Put the other way round: **if this kind of authentication crossed a cleartext connection, those credentials are exposed to anyone who can see the capture**, and for an investigator it's strong evidence of "which account was used". `OAUTHBEARER` is better in that it's a revocable token rather than a password, but if it shows up in packets, treat it as **equivalent to the password until it expires** and revoke it.

## 5. STARTTLS versus TLS from the start { #starttls }

There are two ways to encrypt an SMTP connection.

- **TLS from the start (implicit TLS).** As on port 465, the TLS handshake happens as soon as the connection opens, and SMTP starts inside it (lesson 4.1 [Supplement]).
- **STARTTLS.** It starts in plaintext; if the server advertises `STARTTLS` in its extension list, the client sends the `STARTTLS` command, the server answers `220 Ready to start TLS`, and the TLS handshake happens **on the same TCP connection**. Once the handshake finishes, the client has to send `EHLO` **again**, and the server then gives a fresh extension list. This is what's used on ports 25 and 587 (RFC 3207).

STARTTLS has the advantage of not needing a separate port, but it has a weakness that matters to investigators and attackers alike: **anyone can see and change the dialogue before encryption kicks in**. Strip the server's `250-STARTTLS` line in transit and a client configured for "encrypt if possible" just carries on in plaintext (STRIPTLS, a downgrade). It's also well known that the SMTP inspection feature in older firewalls overwrites the `STARTTLS` line with something like `XXXXXXXA`, with the same result. If you see an odd line like that in the extension list in a capture, it's a sign that a device in the middle is editing the dialogue.

## 6. Lab: two submission servers, four sessions { #lab }

Here's the situation from section 1, built for real. Two servers were started.

- `smtp.corp.example` (`10.10.1.25:587`): set up properly. Requires `STARTTLS` and only allows authentication after TLS.
- `relay-old.corp.example` (`10.10.1.26:587`): an old setup kept for the printers. No TLS, and **authentication allowed in plaintext**. aiosmtpd printed a warning by itself when this one started.

```text
UserWarning: Requiring AUTH while not requiring TLS can lead to security vulnerabilities!
```

Then four sessions were sent.

1. The printer (`10.10.7.50`) sends a scan through the old relay (`AUTH LOGIN`).
2. **`10.10.6.44` (not Younghee's PC)** logs in to the old relay with Younghee's account. It fails once, succeeds on the second attempt, then sends the all-staff email with the HTML attachment (`AUTH PLAIN`).
3. Younghee's real PC (`10.10.6.31`) sends mail through the proper server, doing `STARTTLS` and then logging in.
4. A mail app on the same PC, misconfigured, logs in to the old relay with an `OAUTHBEARER` token.

??? example "Server script (srv42.py)"
    ```python
    #!/usr/bin/env python3
    """Two practice submission servers (aiosmtpd).
     10.10.1.25:587  smtp.corp.example   STARTTLS, AUTH only after TLS (the normal setup)
     10.10.1.26:587  relay-old.corp.example  no TLS, AUTH allowed in the clear (a legacy relay for printers)
    Accepted messages are written to ./spool/<server>-<n>.eml"""
    import ssl, time, base64, itertools, pathlib
    from aiosmtpd.controller import Controller
    from aiosmtpd.smtp import AuthResult, LoginPassword

    USERS = {'yhan': 'Winter-2026!', 'scan-mfp': 'scan1234'}
    TOKENS = {'ya29.EXAMPLE-token-yhan': 'yhan'}
    spool = pathlib.Path('spool'); spool.mkdir(exist_ok=True)
    seq = itertools.count(1)

    def authenticator(server, session, envelope, mechanism, auth_data):
        if isinstance(auth_data, LoginPassword):
            ok = USERS.get(auth_data.login.decode()) == auth_data.password.decode()
            return AuthResult(success=ok, handled=False)
        return AuthResult(success=False, handled=False)

    class Handler:
        def __init__(self, name): self.name = name
        async def handle_DATA(self, server, session, envelope):
            p = spool / f'{self.name}-{next(seq)}.eml'
            p.write_bytes(envelope.original_content)
            return '250 2.0.0 Ok: queued'
        async def auth_OAUTHBEARER(self, server, args):
            # RFC 7628: AUTH OAUTHBEARER <base64 gs2-header ^A auth=Bearer <token> ^A^A>
            raw = base64.b64decode(args[1]).decode()
            tok = raw.split('auth=Bearer ')[1].split('\x01')[0]
            return AuthResult(success=tok in TOKENS, auth_data=TOKENS.get(tok))

    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.load_cert_chain('cert.pem', 'key.pem')
    a = Controller(Handler('smtp'), hostname='10.10.1.25', port=587, server_hostname='smtp.corp.example',
                   tls_context=ctx, require_starttls=True, authenticator=authenticator, auth_required=True)
    b = Controller(Handler('relay-old'), hostname='10.10.1.26', port=587, server_hostname='relay-old.corp.example',
                   authenticator=authenticator, auth_required=True, auth_require_tls=False)
    a.start(); b.start()
    print('listening')
    while True: time.sleep(3600)
    ```

??? example "Client script (send42.py)"
    ```python
    #!/usr/bin/env python3
    """Four submissions for lesson 4.2 (run while dumpcap captures lo)."""
    import smtplib, ssl, base64, time, zlib, struct
    from email.message import EmailMessage
    from email.headerregistry import Address
    from email.utils import make_msgid, formatdate

    def png(w=8, h=8, rgb=(200, 30, 30)):
        raw = b''.join(b'\x00' + bytes(rgb) * w for _ in range(h))
        def chunk(t, d): return struct.pack('>I', len(d)) + t + d + struct.pack('>I', zlib.crc32(t + d))
        return b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', w, h, 8, 2, 0, 0, 0)) + \
               chunk(b'IDAT', zlib.compress(raw)) + chunk(b'IEND', b'')

    # 1) a multifunction printer sends a scan through the legacy relay: AUTH LOGIN, no TLS
    m = EmailMessage()
    m['From'] = 'Scanner 7F <scan-mfp@corp.example>'; m['To'] = 'yhan@corp.example'
    m['Subject'] = 'Scanned document'; m['Date'] = formatdate(localtime=True)
    m['Message-ID'] = make_msgid(domain='mfp7f.corp.example')
    m.set_content('Scanned on MFP-7F.\n')
    m.add_attachment(b'%PDF-1.4\n% practice file\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF\n',
                     maintype='application', subtype='pdf', filename='scan_0001.pdf')
    s = smtplib.SMTP('10.10.1.26', 587, local_hostname='mfp7f.corp.example', source_address=('10.10.7.50', 0))
    s.ehlo(); s.user, s.password = 'scan-mfp', 'scan1234'
    s.auth('LOGIN', s.auth_login); s.send_message(m); s.quit()
    time.sleep(5)

    # 2) someone on 10.10.6.44 uses yhan's account on the legacy relay: one wrong password, then the right one
    m = EmailMessage()
    m['From'] = Address('한영희', 'yhan', 'corp.example'); m['To'] = 'all-staff@corp.example'
    m['Subject'] = '3분기 정산 내역 확인 요청'; m['Date'] = formatdate(localtime=True)
    m['Message-ID'] = make_msgid(domain='corp.example')
    m.set_content('안녕하세요. 첨부한 정산 내역을 열어 확인해 주세요.\n재무팀 한영희 드림\n', cte='quoted-printable')
    m.add_attachment(png(), maintype='image', subtype='png', filename='logo.png', disposition='inline')
    m.add_attachment(b'<html><body><p>Practice file for lesson 4.2.</p>'
                     b'<a href="https://login.example.net/corp">View statement</a></body></html>\n',
                     maintype='text', subtype='html', filename='Q3_statement.html')
    s = smtplib.SMTP('10.10.1.26', 587, local_hostname='WS-0644', source_address=('10.10.6.44', 0))
    s.ehlo()
    for pw in ('Autumn-2026!', 'Winter-2026!'):
        s.user, s.password = 'yhan', pw
        try:
            s.auth('PLAIN', s.auth_plain); break
        except smtplib.SMTPAuthenticationError as e:
            print('auth failed:', e.smtp_code)
    s.send_message(m); s.quit()
    time.sleep(5)

    # 3) yhan's own PC, the normal way: STARTTLS first, then AUTH LOGIN inside TLS
    ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
    m = EmailMessage()
    m['From'] = 'yhan@corp.example'; m['To'] = 'jkim@corp.example'; m['Subject'] = 'Lunch?'
    m['Date'] = formatdate(localtime=True); m['Message-ID'] = make_msgid(domain='corp.example')
    m.set_content('Lunch at 12?\n')
    s = smtplib.SMTP('10.10.1.25', 587, local_hostname='WS-0631', source_address=('10.10.6.31', 0))
    s.ehlo(); s.starttls(context=ctx); s.ehlo()
    s.user, s.password = 'yhan', 'Winter-2026!'
    s.auth('LOGIN', s.auth_login); s.send_message(m); s.quit()
    time.sleep(5)

    # 4) a mail app on yhan's PC using an OAuth bearer token, pointed at the legacy relay by mistake
    m = EmailMessage()
    m['From'] = 'yhan@corp.example'; m['To'] = 'jkim@corp.example'; m['Subject'] = 'Re: Lunch?'
    m['Date'] = formatdate(localtime=True); m['Message-ID'] = make_msgid(domain='corp.example')
    m.set_content('Sounds good.\n')
    s = smtplib.SMTP('10.10.1.26', 587, local_hostname='WS-0631', source_address=('10.10.6.31', 0))
    s.ehlo()
    tok = base64.b64encode(b'n,a=yhan@corp.example,\x01auth=Bearer ya29.EXAMPLE-token-yhan\x01\x01').decode()
    print(s.docmd('AUTH', 'OAUTHBEARER ' + tok))
    s.send_message(m); s.quit()
    ```

    The addresses `10.10.1.25`, `10.10.1.26`, `10.10.7.50`, `10.10.6.31` and `10.10.6.44` were added to loopback, the certificate was made with `openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out cert.pem -days 30 -subj "/CN=smtp.corp.example"`, and everything was run while capturing with `dumpcap -i lo -f "tcp port 587" -w sub.pcap`.

### 6.1 The sessions at a glance { #overview }

**(Lab output)** Trimmed to the client's commands and the server's authentication replies (the `EHLO` reply lines and `250 OK`s have been cut).

```text
$ tshark -r sub.pcap -Y smtp -T fields -e frame.number -e ip.src -e ip.dst \
    -e smtp.req.command -e smtp.req.parameter -e smtp.response.code -e smtp.rsp.parameter
13  10.10.1.26  10.10.7.50          250  AUTH LOGIN OAUTHBEARER PLAIN
17  10.10.7.50  10.10.1.26  AUTH  LOGIN c2Nhbi1tZnA=
18  10.10.1.26  10.10.7.50          334  UGFzc3dvcmQA
19  10.10.7.50  10.10.1.26
20  10.10.1.26  10.10.7.50          235  2.7.0 Authentication successful
21  10.10.7.50  10.10.1.26  mail  from:<scan-mfp@corp.example> size=762
23  10.10.7.50  10.10.1.26  rcpt  to:<yhan@corp.example>
…
47  10.10.1.26  10.10.6.44          250  AUTH LOGIN OAUTHBEARER PLAIN
50  10.10.6.44  10.10.1.26  AUTH  PLAIN AHloYW4AQXV0dW1uLTIwMjYh
51  10.10.1.26  10.10.6.44          535  5.7.8 Authentication credentials invalid
52  10.10.6.44  10.10.1.26  AUTH  PLAIN AHloYW4AV2ludGVyLTIwMjYh
53  10.10.1.26  10.10.6.44          235  2.7.0 Authentication successful
54  10.10.6.44  10.10.1.26  mail  from:<yhan@corp.example> size=1445
56  10.10.6.44  10.10.1.26  rcpt  to:<all-staff@corp.example>
…
79  10.10.1.25  10.10.6.31          250  STARTTLS
83  10.10.6.31  10.10.1.25  STAR  TLS
84  10.10.1.25  10.10.6.31          220  Ready to start TLS
…
124 10.10.1.26  10.10.6.31          250  AUTH LOGIN OAUTHBEARER PLAIN
127 10.10.6.31  10.10.1.26  AUTH  OAUTHBEARER bixhPXloYW5AY29ycC5leGFtcGxlLAFhdXRoPUJlYXJlciB5YTI5LkVYQU1QTEUtdG9rZW4teWhhbgEB
128 10.10.1.26  10.10.6.31          235  2.7.0 Authentication successful
```

The proper server (`10.10.1.25`) **didn't advertise** `AUTH` in its first extension list, only `STARTTLS` (frame 79). From frame 85 onwards it's TLS, so the second `EHLO`, the login, the envelope and the content are all out of sight. The old relay, on the other hand, advertised `AUTH LOGIN OAUTHBEARER PLAIN` straight away on a plaintext connection.

!!! warning "[Caution] `smtp.req.command == \"STARTTLS\"` finds nothing in tshark 4.2.2 (tested)"
    Look at line 83 in the output above. `STARTTLS` has been split into the command `STAR` and the parameter `TLS`. With `-V` you see `Command Line: STARTTLS`, `Command: STAR`, `Request parameter: TLS`. So `-Y 'smtp.req.command == "STARTTLS"'` found 0 packets and `-Y 'smtp.req.command == "STAR"'` found 1. To find sessions that used STARTTLS, it's safer to search on the reply side (`smtp.response.code == 220 && smtp.rsp.parameter contains "TLS"`) or for the TLS handshake that follows on that connection. Filters can quietly return zero like this, so **test a new filter on a capture that should produce results** first.

### 6.2 Reading the credentials { #credentials }

base64 comes straight apart with `base64 -d`.

**(Lab output)**

```text
$ echo c2Nhbi1tZnA= | base64 -d; echo; echo c2NhbjEyMzQ= | base64 -d; echo
scan-mfp
scan1234
$ echo AHloYW4AV2ludGVyLTIwMjYh | base64 -d | od -c
0000000  \0   y   h   a   n  \0   W   i   n   t   e   r   -   2   0   2
0000020   6   !
$ echo bixhPXloYW5AY29ycC5leGFtcGxlLAFhdXRoPUJlYXJlciB5YTI5LkVYQU1QTEUtdG9rZW4teWhhbgEB | base64 -d | od -c
0000000   n   ,   a   =   y   h   a   n   @   c   o   r   p   .   e   x
0000020   a   m   p   l   e   , 001   a   u   t   h   =   B   e   a   r
0000040   e   r       y   a   2   9   .   E   X   A   M   P   L   E   -
0000060   t   o   k   e   n   -   y   h   a   n 001 001
$ echo UGFzc3dvcmQA | base64 -d | od -c
0000000   P   a   s   s   w   o   r   d  \0
```

- `PLAIN` has the username and password between the `\0`s. The first field (authzid) is empty.
- `OAUTHBEARER` has `n,a=user,` followed by `auth=Bearer <token>`, separated by `\x01`.
- The server's `334` prompt varies between servers. `Username:` and `Password:` are common (`VXNlcm5hbWU6` and `UGFzc3dvcmQ6` in base64), but aiosmtpd 1.4.6 sent `Password\0`, with a trailing NUL. And because this client sent the username up front on the `AUTH LOGIN` line, the server only asked for the password. Rules that search for the prompt text can miss when the server changes.

Wireshark can decode these values too, but it's **off by default**.

**(Lab output)** With default settings the value stays in base64, and `PLAIN` gets a warning.

```text
$ tshark -r sub.pcap -V -Y frame.number==50 | sed -n '/Simple Mail/,$p'
Simple Mail Transfer Protocol
    Command Line: AUTH PLAIN AHloYW4AQXV0dW1uLTIwMjYh\r\n
        Command: AUTH
        Request parameter: PLAIN AHloYW4AQXV0dW1uLTIwMjYh
        Username/Password: AHloYW4AQXV0dW1uLTIwMjYh
            [Expert Info (Warning/Protocol): base64 decode failed or is not enabled (check SMTP preferences)]
```

```text
$ tshark -o smtp.decryption:TRUE -r sub.pcap -V -Y frame.number==50 | sed -n '/Simple Mail/,$p'
Simple Mail Transfer Protocol
    Command Line: AUTH PLAIN AHloYW4AQXV0dW1uLTIwMjYh\r\n
        Command: AUTH
        Request parameter: PLAIN AHloYW4AQXV0dW1uLTIwMjYh
        Username: yhan
        Password: Autumn-2026!
```

In the GUI the same setting is Edit → Preferences → Protocols → SMTP, "Decode Base64 encoded AUTH parameters". There's also a statistic that gathers credentials (`-z credentials`), but it wasn't complete for this capture.

```text
$ tshark -o smtp.decryption:TRUE -r sub.pcap -q -z credentials
===================================================================
Packet     Protocol         Username         Info
------     --------         --------         --------
19         SMTP             (null)           Username in packet 0
50         SMTP             yhan
52         SMTP             yhan
===================================================================
```

The session that sent the username up front on the `AUTH LOGIN` line (frame 17) shows the username as `(null)`, and `OAUTHBEARER` (frame 127) is missing altogether. Use summaries like this only as **a starting point**, and check the authentication commands (`smtp.req.command == "AUTH"`) and the reply code straight after them yourself.

Putting it together, this is what the capture tells you.

| Session | Source | Account | Result | Meaning |
| --- | --- | --- | --- | --- |
| 1 | `10.10.7.50` (printer) | `scan-mfp` / `scan1234` | Success | The printer account exposed in plaintext |
| 2 | `10.10.6.44` | `yhan` / `Autumn-2026!` | **Failure (535)** | A wrong-password attempt |
| 2 | `10.10.6.44` | `yhan` / `Winter-2026!` | Success | **Login with the real password from somewhere other than Younghee's PC** |
| 3 | `10.10.6.31` (Younghee's PC) | Unknown (TLS) | Unknown | The normal path |
| 4 | `10.10.6.31` | `yhan`'s OAuth token | Success | The token exposed in plaintext |

### 6.3 Pulling out attachments { #carving }

**(Lab output)** Wireshark can export messages sent with `DATA` as `.eml` files (the `imf` object type).

```text
$ tshark -r sub.pcap -q --export-objects imf,imf
$ ls imf
'=%3futf-8%3fb%3fM+u2hOq4sCDsoJXsgrAg64K07JetIO2ZleyduCDsmpTssq0=%3f=.eml'
'Re%3a Lunch%3f.eml'
'Scanned document.eml'
```

The file names come from `Subject:`, but the encoded-word isn't decoded, and characters such as `?` and `:` are written as `%3f` and `%3a`. You can't tell what the Korean-subject message is from its name. And, naturally, there's no file for the message from session 3, which went over TLS (three files).

Here's a short script that unpacks the MIME parts of an extracted `.eml` and records hashes.

```python
#!/usr/bin/env python3
"""List the MIME parts of a message and save attachments with their SHA-256."""
import sys, hashlib, pathlib
from email import policy
from email.parser import BytesParser

msg = BytesParser(policy=policy.default).parse(open(sys.argv[1], 'rb'))
out = pathlib.Path(sys.argv[2]); out.mkdir(exist_ok=True)
print('From:', msg['From']); print('Subject:', msg['Subject'])
for i, part in enumerate(msg.walk()):
    if part.is_multipart():
        print(f'[{i}] {part.get_content_type()} boundary={part.get_boundary()}'); continue
    data = part.get_payload(decode=True)
    name = part.get_filename()
    print(f'[{i}] {part.get_content_type():<11} {str(part["Content-Transfer-Encoding"]):<16} '
          f'{str(part.get_content_disposition()):<10} {len(data):>4} bytes  {name or ""}')
    if name:
        (out / name).write_bytes(data)
        print(f'     sha256 {hashlib.sha256(data).hexdigest()}')
```

**(Lab output)**

```text
## imf/=%3futf-8%3fb%3fM+u2hOq4sCDsoJXsgrAg64K07JetIO2ZleyduCDsmpTssq0=%3f=.eml
From: 한영희 <yhan@corp.example>
Subject: 3분기 정산 내역 확인 요청
[0] multipart/mixed boundary================1852256402590844750==
[1] text/plain  quoted-printable None         99 bytes
[2] image/png   base64           inline       74 bytes  logo.png
     sha256 59edf55565bcecb9dede3d708fcf92e81ada5391a064bc2bdba46b51fb529e15
[3] text/html   base64           attachment  122 bytes  Q3_statement.html
     sha256 786b7a70ae77305b585586e1b7c8c4cb76122b2aaa2c40c631d5bff375dbf855
## imf/Scanned document.eml
From: Scanner 7F <scan-mfp@corp.example>
Subject: Scanned document
[0] multipart/mixed boundary================2991678426419850160==
[1] text/plain  7bit             None         19 bytes
[2] application/pdf base64           attachment   61 bytes  scan_0001.pdf
     sha256 d37d6041a4992ac3e9d6eecd5daa28bf178b19a4799cf1aa4ea3d1d0772be9fc
```

Python's `email` library decoded the encoded-words and showed `From` and `Subject` in Korean. The hash of `Q3_statement.html` matched the SHA-256 of the original bytes in the sending script (`786b7a70…`). Recording **a hash match** between an extracted file and the original like this means nobody can argue later about whether the file handed to the analysis team is the one that was in the email.

### 6.4 The same capture in Zeek { #zeek }

**(Lab output)** The main columns of `smtp.log` (selected columns only).

```text
id.orig_h   id.resp_h   helo                mailfrom               rcptto                 subject                                                  tls  path
10.10.7.50  10.10.1.26  mfp7f.corp.example  scan-mfp@corp.example  yhan@corp.example      Scanned document                                         F    10.10.1.26,10.10.7.50
10.10.6.44  10.10.1.26  WS-0644             yhan@corp.example      all-staff@corp.example =?utf-8?b?M+u2hOq4sCDsoJXsgrAg64K07JetIO2ZleyduCDsmpTssq0=?= F    10.10.1.26,10.10.6.44
10.10.6.31  10.10.1.25  WS-0631             -                      -                      -                                                        T    10.10.1.25,10.10.6.31
10.10.6.31  10.10.1.26  WS-0631             yhan@corp.example      jkim@corp.example      Re: Lunch?                                               F    10.10.1.26,10.10.6.31
```

- **There's no column for the authenticated account.** Zeek 9.0.1's `smtp.log` doesn't record the username used with `AUTH`. To see who logged in, you need the packets or the mail server's log.
- `subject` stays as an encoded-word. To search for Korean subjects you have to decode it first.
- On the line where `tls` is `T`, Zeek can't see past `STARTTLS`, so the envelope and subject are empty and `last_reply` was `220 Ready to start TLS`. The TLS details for that connection are recorded separately in `ssl.log` (`version` was `TLSv13`).
- `path` is Zeek's summary of the `Received:` path from lesson 4.1. First comes this connection's server, and further along are earlier hop addresses read from the message's `Received:` headers (this lab's servers don't add `Received:`, so there are only two).

**(Lab output)** Attachments are recorded in `files.log`. With Zeek 9.0.1's default settings, though, the `md5`, `sha1` and `sha256` columns were all `-` (empty). You need to load the `frameworks/files/hash-all-files` script as well to get hashes.

```text
$ zeek -C -r sub.pcap frameworks/files/hash-all-files
$ zeek-cut source mime_type filename seen_bytes sha256 < files.log
SMTP  text/plain       -                  20   81144298864ab2556fb276b9cbaf1b83530f092a2696051feffb2940227547ca
SMTP  application/pdf  scan_0001.pdf      61   d37d6041a4992ac3e9d6eecd5daa28bf178b19a4799cf1aa4ea3d1d0772be9fc
SMTP  -                -                  103  c2213ae49e195bdbd3d7404bfe2915a1b269c6b078bb36d2b50d9491425d49a8
SMTP  image/png        logo.png           74   59edf55565bcecb9dede3d708fcf92e81ada5391a064bc2bdba46b51fb529e15
SMTP  text/html        Q3_statement.html  122  786b7a70ae77305b585586e1b7c8c4cb76122b2aaa2c40c631d5bff375dbf855
SMTP  text/plain       -                  14   229846040f7b9d7025d8be129eec0138ec109aa58ec12f0df3eb23ac04c33058
```

The SHA-256 values of the three attachments (`scan_0001.pdf`, `logo.png`, `Q3_statement.html`) matched the ones extracted with Python. If you want to search the whole organisation by mail attachment hash in a production Zeek, first check that this script is switched on.

## 7. Interpreting it in a real investigation { #in-practice }

For this incident, the heart of the report comes out like this.

- **Who sent it.** The all-staff email was sent by logging in to the old relay as `yhan` from `10.10.6.44`. The first attempt failed with a different password; the second succeeded with **the real password**. Younghee's PC is `10.10.6.31`. So the conclusion is that **the password was leaked and used from a different device**. Next steps: look into the user and the device at `10.10.6.44`, and check whether the same password was used for other services (VPN, webmail).
- **How they got it (candidate leak paths).** In the same capture, this account's **OAuth token** and the printer account crossed the wire in plaintext. Anyone who could see the network in front of the old relay could have collected credentials. You can't conclude that this was the leak path, but it's a risk that must be in the report. Change the exposed passwords, revoke the token, and fix the setting that allows plaintext authentication.
- **Who received it.** The envelope has a single `RCPT TO`, `all-staff@corp.example`, but that's a distribution list. Count the actual recipients from the mail server's record of expanding the list (the `to=` lines in the server log).
- **What was attached.** `Q3_statement.html` (SHA-256 `786b7a70…`) contains a link to an outside login page. Search other mailboxes, proxy logs (Part 1) and DNS records (Part 2) by this hash and the link's domain to find **who opened it and connected**.
- **Record what you can't see, too.** The account and content of the TLS session (session 3) can't be determined from this capture. Fill that in from the proper server's log.

## 8. Supplement as of 2026 { #updates-2026 }

!!! info "[Supplement] Enforcing STARTTLS between servers: MTA-STS and DANE (checked: 2026-12-10)"
    `STARTTLS` between servers (port 25) is "encrypt if you can, plaintext if you can't" by default, which leaves it open to the downgrade in section 5. Two standards guard against that. With **MTA-STS** (RFC 8461), the receiving domain publishes a policy over HTTPS saying "connect to our MX only over TLS, with this certificate name". With **DANE** (RFC 7672), the MX's certificate details go in a TLSA record signed with DNSSEC. Both are used alongside **TLS-RPT** (RFC 8460) for failure reports. In an investigation, if the other domain has such a policy and you still see a plaintext SMTP session, you can ask whether the sender ignored the policy or something in the middle changed the dialogue.

!!! info "[Supplement] Timeline for retiring Basic auth for SMTP AUTH in Exchange Online (checked: 2026-12-10)"
    Microsoft announced in 2024 that it would remove username-and-password SMTP AUTH (Client Submission) from Exchange Online. It originally planned to do so between 1 March and 30 April 2026, but the 27 January 2026 update changed the timeline: at **the end of December 2026** it's disabled by default for existing tenants (admins can switch it back on), tenants created after that can't use it by default, and **the final removal date will be announced in the second half of 2027**. So in 2026–2027 incidents you may well come across tenants that have switched Basic auth back on for printers or old line-of-business apps. Source: [Exchange Team Blog](https://techcommunity.microsoft.com/blog/exchange/exchange-online-to-retire-basic-auth-for-client-submission-smtp-auth/4114750), Message Center MC786329.

!!! info "[Supplement] Implementation flaws in STARTTLS itself (checked: 2026-12-10)"
    The research "Why TLS is better without STARTTLS", presented at USENIX Security 2021, found more than 40 vulnerabilities in the STARTTLS implementations of mail clients and servers. A typical one is **command injection**: commands slipped in as plaintext just before the switch to TLS get executed after TLS is up. The researchers recommended using **TLS from the start (implicit TLS)** rather than STARTTLS wherever possible, which lines up with RFC 8314. If you see other commands tacked onto the same packet as `STARTTLS` in a capture, it may be an attempt like this, so keep an eye out. Source: [USENIX Security 2021 presentation](https://www.usenix.org/conference/usenixsecurity21/presentation/poddebniak).

## 9. Summary { #summary }

- An SMTP dialogue runs `220` greeting → `EHLO` and extension list → (`STARTTLS`) → (`AUTH`) → `MAIL FROM` → `RCPT TO` → `DATA` … `.` → `250 queued` → `QUIT`. With `PIPELINING` commands arrive bundled; with `BDAT` there's no full-stop line. Commands are case-insensitive.
- Attachments and non-ASCII characters travel as MIME. Split the parts on the boundary string, read each part's headers (type, encoding, file name, `inline`/`attachment`), then decode the base64 or quoted-printable. Korean in subjects and names is an encoded-word (`=?utf-8?b?…?=`).
- `LOGIN`, `PLAIN` and `OAUTHBEARER` are only base64. If you saw them on a cleartext connection, the account is exposed, and for an investigator it's direct evidence of the account being used.
- After `STARTTLS`, accounts and content are out of sight. A properly configured server doesn't advertise `AUTH` before TLS.
- tshark 4.2.2 splits `STARTTLS` into `STAR` + `TLS`. Credential decoding (`smtp.decryption`) is off by default, and the `-z credentials` summary can be incomplete. Zeek's `smtp.log` has no authenticated account, and hashes only appear in `files.log` if you load `hash-all-files`.
- Match extracted attachments against the original by hash, and record it.

## Review questions { #review }

**Question 1. (Reply codes)** In one session, 47 of 50 `RCPT TO` commands got `250` and 3 got `550 5.1.1`. Then `DATA` was followed by `250`. How many people did the message go to?

??? success "Answer and explanation"
    The server accepted the message only for the **47** recipients that got `250`. `550 5.1.1` is a permanent failure meaning "no such recipient", and those 3 don't get it. Failures like these turn up when an attacker sends to guessed addresses, and the failed addresses can be **a clue to the address list the attacker holds**. Confirm actual delivery from the `to=` lines in the server log.

**Question 2. (base64)** In a plaintext SMTP capture you see `AUTH PLAIN dGVzdAB0ZXN0AHAkc3cwcmQ=`. What can you tell?

??? success "Answer and explanation"
    Decoded, it's `test\0test\0p$sw0rd`. `PLAIN` is `authzid \0 username \0 password`, so both the authzid and the username are `test` and the password is `p$sw0rd`. Check whether the server's next reply was `235` or `535` to see whether it worked, and if it did, treat the account as exposed and have the password changed. Whether to write the password into the report as is depends on your organisation's rules (it's usually masked or recorded as a hash).

**Question 3. (STARTTLS)** Zeek's `smtp.log` has lots of lines where `tls` is `T` and `mailfrom`, `rcptto` and `subject` are all `-`. A colleague says "these connections dropped without sending any mail". Right?

??? success "Answer and explanation"
    No. `tls` being `T` means the connection switched to encryption with `STARTTLS`; Zeek couldn't see the envelope or content after that, so they're left as `-`. This log can't tell you whether mail was sent. Check the byte counts in `conn.log` (did several KB or more cross after TLS?) and the mail server's log.

**Question 4. (Filters)** A colleague reports: "I searched last month's capture with `smtp.req.command == \"STARTTLS\"` and got zero hits, so no sessions used STARTTLS." How do you respond?

??? success "Answer and explanation"
    In tshark 4.2.2, `STARTTLS` is split into the command `STAR` and the parameter `TLS`, so that filter can return zero (tested in section 6.1). Ask them to search again with `smtp.req.command == "STAR"`, or for the server reply `220 ... TLS`, or for a TLS handshake on SMTP ports (`tcp.port in {25, 587} && tls.handshake.type == 1`). When a filter returns zero, it's a good habit to test it first on a small capture that should produce results. And don't forget to re-check with the Wireshark version you're actually using.

**Question 5. (Inline images)** The only attachment in a phishing email is an `image/png` with `Content-Disposition: inline`, and there are no links. Can you call it harmless?

??? success "Answer and explanation"
    You can't be sure. `inline` makes the receiving program draw the image straight away in the preview, so if the file targets a flaw in an image-parsing library, it can be dangerous without the user clicking anything. Also, the `image/png` type and `.png` name were written by the sender and may not match the real content. Extract it, check the real format with `file`, search threat intelligence by hash, and analyse it in an isolated environment if needed. Also check for other leads (if it's an external image acting as a tracking pixel, look for `<img src=…>` in an HTML body).

**Question 6. (The invisible account)** In an environment with only Zeek logs, as in section 6.4, you need to know "which account sent it". What can you look at?

??? success "Answer and explanation"
    Zeek 9.0.1's `smtp.log` has no authenticated account. Look at the mail server (MSA) log: `sasl_username=` for Postfix; sign-in records (Entra ID sign-in logs) and message trace for Microsoft 365; protocol logs for on-premises Exchange. If the session was plaintext and full packets survive, you can decode it yourself as in section 6.2. Make it clear in the report that `mailfrom` and `from` are only values written by the sender and aren't guaranteed to match the account that logged in.

## References { #references }

- Tools used in the working environment: aiosmtpd 1.4.6, Python 3.13 `smtplib` and `email`, OpenSSL 3.0.13, dumpcap and tshark 4.2.2, Zeek 9.0.1 (the official Docker image). Output was produced around midday on 2026-12-10 (KST).
- RFC 5321 [SMTP](https://www.rfc-editor.org/rfc/rfc5321) (section 4.5.2, dot-stuffing), RFC 3463 [Enhanced Mail System Status Codes](https://www.rfc-editor.org/rfc/rfc3463), RFC 2920 [Pipelining](https://www.rfc-editor.org/rfc/rfc2920), RFC 3030 [CHUNKING/BDAT](https://www.rfc-editor.org/rfc/rfc3030). Checked: 2026-12-10.
- RFC 2045 [MIME Part One](https://www.rfc-editor.org/rfc/rfc2045), RFC 2047 [MIME Part Three: Message Header Extensions](https://www.rfc-editor.org/rfc/rfc2047), RFC 2183 [Content-Disposition](https://www.rfc-editor.org/rfc/rfc2183), RFC 6531 [SMTPUTF8](https://www.rfc-editor.org/rfc/rfc6531). Checked: 2026-12-10.
- RFC 4954 [SMTP AUTH](https://www.rfc-editor.org/rfc/rfc4954), RFC 4616 [PLAIN](https://www.rfc-editor.org/rfc/rfc4616), RFC 7628 [OAUTHBEARER](https://www.rfc-editor.org/rfc/rfc7628), RFC 3207 [STARTTLS](https://www.rfc-editor.org/rfc/rfc3207). Checked: 2026-12-10.
- RFC 8461 [MTA-STS](https://www.rfc-editor.org/rfc/rfc8461), RFC 7672 [DANE for SMTP](https://www.rfc-editor.org/rfc/rfc7672), RFC 8460 [TLS-RPT](https://www.rfc-editor.org/rfc/rfc8460). Checked: 2026-12-10.
- Microsoft, [Exchange Online to retire Basic auth for Client Submission (SMTP AUTH)](https://techcommunity.microsoft.com/blog/exchange/exchange-online-to-retire-basic-auth-for-client-submission-smtp-auth/4114750) (updated 2026-01-27). Checked: 2026-12-10.
- Poddebniak et al., [Why TLS is better without STARTTLS](https://www.usenix.org/conference/usenixsecurity21/presentation/poddebniak), USENIX Security 2021.
- Zeek, [smtp/main.zeek](https://docs.zeek.org/en/master/scripts/base/protocols/smtp/main.zeek.html), [hash-all-files.zeek](https://docs.zeek.org/en/master/scripts/policy/frameworks/files/hash-all-files.zeek.html).
- In this series: [4.1](email-path-and-headers.md), [2.8 Zeek](../part-2/zeek.md), [3.7 FTP](../part-3/ftp.md) (credentials in plaintext protocols).

!!! note "About this page"
    A personal study note, rewritten from a range of learning materials. The mail servers, messages and captures were built and run first-hand; the case, accounts and addresses are hypothetical.
