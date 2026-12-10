---
title: "Module 2: Hyper-Realistic Social Engineering and Identity Theft"
tags:
  - training
  - blue-team
  - soc
  - ai
  - identity
  - entra-id
---

# Module 2. Hyper-Realistic Social Engineering and Identity Theft: ITDR and Token Replay Hunting { #identity }

**Duration:** 90 minutes (60 theory + 30 lab)

| Item | Detail |
|---|---|
| Audience | Security beginners to junior SOC analysts |
| MITRE ATT&CK tactics | `TA0001 (Initial Access)`, `TA0006 (Credential Access)`, `TA0003 (Persistence)`, `TA0005 (Defense Evasion)` |
| Techniques | `T1566 (Phishing)`, `T1557 (Adversary-in-the-Middle)`, `T1539 (Steal Web Session Cookie)`, `T1550.004 (Web Session Cookie)`, `T1528 (Steal Application Access Token)`, `T1098.005 (Device Registration)`, `T1556.006 (Multi-Factor Authentication)`, `T1564.008 (Email Hiding Rules)` |
| Key terms | AiTM, OAuth device code phishing, FIDO2/WebAuthn, Token Protection, SessionId, ITDR, malicious inbox rules |
| Course overview | [SOC Defence Against AI-Accelerated Attacks](index.md) · Previous: [Module 1](module-1.md) |

## 0. Before you start { #before-you-start }

### 0.1. What you'll be able to do after this lesson { #learning-goals }

1. Explain **why ordinary MFA (SMS, OTP, app push) falls to AiTM phishing and device code phishing**.
2. Explain, with a diagram, how **FIDO2/passkeys** stop phishing (origin binding).
3. Read and fix detection queries that find **the same SessionId being used from a different ASN and browser** in Entra ID logs.
4. Recognise the **persistence an attacker leaves behind (MFA devices, inbox rules)** and respond in the right order.
5. Use a Python script in a local lab to tell normal users apart from a compromised account.

### 0.2. Identity terms to know first { #identity-basics }

This module is much easier once you know how "signing in" actually works. If any of these are new, read the table first.

| Term | Plain explanation | Analogy |
|---|---|---|
| **IdP (Identity Provider)** | The "identity check server" that handles sign-in for you — Microsoft Entra ID, Okta, Google Workspace, etc. | The building manager's office |
| **SSO (Single Sign-On)** | Sign in once and use Outlook, Teams, SharePoint and so on without signing in again | One check at the office gets you into every facility in the complex |
| **MFA (multi-factor authentication)** | Password plus an extra check (SMS code, app approval, security key, etc.) | Key plus fingerprint |
| **Session cookie** | Proof that sign-in is done. The browser carries it, and while it has it you aren't asked to sign in again | A resident's access wristband |
| **Access token** | A short-lived permit for a specific service (e.g. mail), usually valid for about an hour | A day pass for the gym |
| **Refresh token** | A longer-lived permit used to get a new access token when the old one expires | A card for renewing your pass |
| **PRT (Primary Refresh Token)** | A "device master token" issued to Entra-registered devices such as Windows PCs, used to sign in to many apps automatically | A resident's car registration |
| **ASN (autonomous system number)** | A number showing which telco or company an IP address belongs to — e.g. Telstra is 1221 | The IP's "carrier number" |
| **Conditional Access** | An Entra feature that allows or blocks sign-in based on conditions like "company devices only" or "Australia only" | The building's access rules |

!!! tip "The one sentence to remember from this module"
    What attackers really want isn't your password — it's your **session cookies and tokens**, because with those they get straight in without going through MFA again.

---

## Part 1: Attack mechanics and preventive architecture { #part-1 }

## 1. Overview and threat landscape { #overview }

### Core idea: "Attackers don't break in any more. They log in." { #log-in-not-break-in }

Companies used to protect their networks with a firewall "castle wall". But with cloud services (Microsoft 365, Google Workspace) and remote work now everywhere, staff sign in to company services over the internet from home, cafés and airports. The line between inside and outside the wall has blurred. So **"who signed in" (identity)** has effectively become the last line of defence.

Generative AI combined with **Phishing-as-a-Service (PhaaS)** kits has made things harder still.

- **You can no longer spot phishing by its bad grammar.** AI matches natural phrasing, the company's tone and even local expressions.
- **Phishing kits are rented by subscription.** Criminals without much skill can run an AiTM phishing site for a monthly fee. (Examples include PhaaS kits such as Tycoon 2FA and EvilProxy, and the open-source tool Evilginx.)
- **Ordinary MFA (SMS, OTP, app push) gets bypassed.** The AiTM and device code attacks below don't *break* MFA — they let the victim **pass MFA normally, then steal the result**.

### An analogy for beginners: three stages of apartment security { #apartment-analogy }

| Stage | Attack | In apartment terms | Typical countermeasure |
|---|---|---|---|
| 1 | **Password theft** | Secretly copying a resident's front-door key | Add a fingerprint/OTP lock = ordinary MFA |
| 2 | **Deepfake voice phishing (vishing)** | Ringing the building office (IT help desk) in a resident's voice: *"My fingerprint reader's broken — please switch my access to my new phone"* | Stronger identity checks |
| 3 | **AiTM session theft (token replay)** | Copying the **resident's access wristband (session cookie)** at the door, right after they've passed the key and fingerprint checks. As long as you wear the wristband, the guard (server) never asks for ID again | Make the wristband stick to that person's body (device) = Token Protection, FIDO2 |

### What has actually happened { #real-cases }

- **Help desk impersonation:** the 2023 MGM Resorts breach in the US was widely reported to have started with attackers ringing the IT help desk while impersonating an employee to get account access (the group known as "Scattered Spider"). It was **people and process**, not technology, that gave way.
- **Device code phishing:** in February 2025, Microsoft warned that a group it calls "Storm-2372" was taking over government and business accounts with device code phishing. The victims signed in on the real Microsoft site.
- **AiTM phishing kits:** AiTM-as-a-service kits have become a mainstay of phishing against Microsoft 365 and Google accounts, and security vendors report large campaigns every year.

---

## 2. AI-driven hyper-realistic social engineering (Human Layer) { #human-layer }

### 2.1. Context-aware spear phishing and thread hijacking { #thread-hijacking }

**Thread hijacking** is when an attacker cuts into a real email conversation that's already under way. To the recipient it's "a reply to the thread we were on yesterday", so it's hard to doubt.

1. **Initial access and context gathering:** first take over the mailbox of a weakly protected supplier or an internal staff member.
2. **LLM-based context learning:** pull recent invoices, project schedules and contract threads from that mailbox, feed them to an LLM, and mimic the sender's tone, forms of address and habits (e.g. Aussie sign-offs like "Cheers" or "No worries").
3. **Send a believable reply:** slip a reply into the live conversation along the lines of "Our bank details have changed — please use the new account from this invoice on."

!!! example "Why it's dangerous: BEC (business email compromise)"
    Fraud that gets someone to change payment details like this is called **BEC (business email compromise)**. There's no malicious attachment and no odd link — just an "ordinary work email" — so email security tools struggle to catch it. The most effective defence is a process: **verify any change of bank details by phoning a number you already have, not by replying to the email.**

### 2.2. Getting past the secure email gateway (SEG) { #seg-evasion }

A **SEG (secure email gateway)** inspects links and attachments before mail reaches the inbox. Attackers dodge it like this:

| Technique | How it gets past | What defenders can do |
|---|---|---|
| **Quishing (QR code phishing)** | Hides the malicious URL in a QR code inside an image or PDF rather than as text. URL filters can't read it, and staff scan it with a **personal phone** that has weaker security controls | QR image analysis; train staff "never sign in via a QR code in an email" |
| **Anti-bot and dynamic decoys** | Uses CAPTCHAs such as Cloudflare Turnstile to keep security vendors' scanners out, and sends data-centre IPs or headless browsers (automated browsers with no screen) to a harmless site | Time-of-click re-checking, a user "report phishing" button |
| **Abusing legitimate services** | Puts the phishing link behind trusted domains like SharePoint, Google Docs or Dropbox | Don't rely on domain reputation alone |

### 2.3. Real-time deepfake vishing and help desk deception { #deepfake-vishing }

**Vishing** is voice + phishing — phishing over the phone.

1. The attacker collects **short voice samples** of the target from YouTube, LinkedIn videos, voicemail greetings and the like. Modern voice synthesis can produce a convincing voice from as little as a few tens of seconds.
2. They **spoof the caller ID** so it looks like an internal number or the person's own mobile, and ring the IT help desk.
3. They add **background noise** (airport, traffic) to cover the synthetic voice's rough edges and pile on pressure: "I'm travelling and this is urgent."
4. The goal is an **MFA reset** or a **Temporary Access Pass (TAP)**. A TAP is a temporary passcode in Entra ID that lets a staff member who lost their MFA device register a new one — in an attacker's hands, it registers the attacker's device as a "legitimate MFA device".

!!! warning "The help desk is 'human MFA'"
    However strong your MFA is, it's worthless if the help desk resets it after one phone call. Treat help desk procedure as part of your MFA (section 4.3).

---

## 3. Anatomy of identity theft techniques that defeat MFA (Protocol Layer) { #protocol-layer }

### 3.1. The AiTM (Adversary-in-the-Middle) reverse proxy { #aitm }

A **reverse proxy** is normally a legitimate component that sits in front of a web server, receiving and forwarding requests. AiTM phishing kits abuse it to **sit invisibly between the victim and the real sign-in server (IdP)**, relaying the whole sign-in in real time.

![AiTM flow. When the victim clicks the phishing link, the AiTM proxy fetches the real sign-in server's page and shows it with only the address swapped. The username, password and MFA approval the victim enters are all passed straight to the real server, and the proxy copies the session cookie the real server issues. The attacker then signs in from a residential proxy IP using the stolen cookie, and is not asked for a password or MFA again.](figures/aitm-flow.svg)

The key moment is **step ⑩**. Because the victim entered the real password and approved real MFA, the real server issues a session cookie as normal. The proxy **copies** that cookie before passing it on. At step ⑪ the victim lands on the real Microsoft 365, so nothing seems wrong.

**Cookies and tokens typically stolen**

| Platform | Cookie / token names | What they are |
|---|---|---|
| Microsoft Entra ID | `ESTSAUTH`, `ESTSAUTHPERSISTENT`, OAuth access/refresh tokens | Sign-in session cookies and API tokens |
| Okta | `sid`, `idx` | Okta session cookies |
| Google | `SID`, `HSID`, `SSID`, etc. | Google account session cookies |

**The attack's two-tier infrastructure**

| Tier | Role | Where it comes from |
|---|---|---|
| **Tier 1 (kit relay)** | Hosts the phishing page, relays sign-in and steals the cookie | Cloud VPS → **data-centre ASN** (e.g. M247, DigitalOcean) |
| **Tier 2 (operator console)** | Uses the stolen cookie to read and tamper with the real mailbox | **Residential proxy** in the victim's country → home ISP ASN (e.g. Telstra, Optus in Australia) |

Attackers use residential proxies at Tier 2 to look like "an Australian employee on home internet in Australia". But that very setup creates a **detection signal**.

!!! danger "Key detection signal: cross-tier ASN pivot"
    If **the same session (SessionId)** jumps from a **data-centre ASN to a residential ASN** within minutes, and the browser and OS change too, strongly suspect AiTM token replay. Real users almost never "move" from a cloud server to their home in a few minutes while switching operating systems.

### 3.2. OAuth device code phishing { #device-code-phishing }

Devices with awkward input, such as smart TVs or meeting-room kit, sign in with the **device code flow (Device Authorization Grant, RFC 8628)**. The TV shows "Go to microsoft.com/devicelogin and enter code ABCD-1234"; you enter it on your phone and the TV is signed in. It's an entirely legitimate standard. The attacker simply **puts their own script where the TV would be**.

![Device code phishing flow. The attacker's script asks Microsoft Entra ID for a device code, receives ABCD-1234, and keeps checking for a token. The attacker emails the victim asking them to enter the code at microsoft.com/devicelogin. When the victim completes sign-in and MFA on the real Microsoft site, the token is issued to the attacker. URL filters and FIDO2 both pass because the domain is real.](figures/device-code-flow.svg)

**Why it's especially dangerous**

- The victim goes to the **genuine official domain (`microsoft.com/devicelogin`)**. Neither the URL filter nor the victim feels fooled.
- Sign-in happens on the real site, so **FIDO2 security keys pass as normal**. FIDO2 stops *fake sites*; it can't stop you approving someone else's device *on the real site*.
- Codes are typically only valid for about 15 minutes, so attackers use pretexts like "your Teams meeting code" to get the victim to enter it **right now**.

!!! tip "The most reliable defence"
    Most staff never need device code sign-in. Block device code flow organisation-wide with the Conditional Access **authentication flows** condition, and exempt only the devices that genuinely need it (such as meeting-room kit) via a separate group (section 4.2).

### 3.3. Post-compromise persistence { #persistence }

A stolen session cookie eventually expires. So as soon as attackers get in, they set up **ways to get back in later**. This is called **persistence**.

| Technique | What it does | Why it's dangerous | ATT&CK |
|---|---|---|---|
| **Registering a rogue secondary MFA method** | Adds the attacker's Authenticator app or VoIP number as an MFA method on the victim's account | Once they get the password again, MFA goes to the attacker's phone | T1556.006 |
| **Rogue device registration** | Registers the attacker's device in Entra ID as if it were a company device | That device receives a PRT and signs in to many apps automatically | T1098.005 |
| **Stealthy inbox rules** | Automatically marks mail containing words like `invoice`, `wire`, `security` or `phishing` as read and moves it to rarely viewed folders such as `RSS Feeds` or `Deleted Items` | Hides a supplier's "did your bank details really change?" email or a security team warning from the victim | T1564.008 |
| **OAuth app consent** | Grants a malicious app "read mail" permission in the victim's name | The app's permission survives a password change | T1528 |

---

## 4. Blue team preventive architecture (Preventive Engineering) { #prevention }

### 4.1. Phishing-resistant MFA: FIDO2 / WebAuthn / passkeys { #fido2 }

**FIDO2** is a standard for signing in with **public-key cryptography** instead of a password. Its browser side is **WebAuthn**, and **passkeys** make it easy to use. Hardware security keys (YubiKey and the like), Windows Hello and phone passkeys all fall under this umbrella.

The key idea is **origin binding**.

![FIDO2 origin binding. On the real site login.microsoftonline.com, the browser puts the origin into the data to be signed; a passkey exists for that domain, so it signs and sign-in succeeds. On the phishing site login-m365-auth[.]com, the origin is the phishing domain; there is no passkey for it, so nothing is signed and the proxy has nothing to relay.](figures/fido2-origin-binding.svg)

1. When a passkey is registered, **the domain it's for** is stored with it (e.g. only for `login.microsoftonline.com`).
2. When a user tries to sign in on a phishing site (`login-m365-auth[.]com`), **the browser itself puts the real address-bar domain into the data to be signed (`clientDataJSON`)**. The web page can't change this value.
3. The security key or passkey has no key for that domain, so it doesn't produce a signature. Even if a signature were somehow produced, the real server would see that the `origin` isn't its own domain and reject it.

In other words, **people can be fooled by a look-alike address, but browsers and security keys can't**. That's why FIDO2 structurally stops AiTM. Remember, though, that device code phishing (3.2) happens on the real site, so FIDO2 alone doesn't stop it.

### 4.2. Token Protection and Conditional Access { #token-protection }

| Control | What it does | Attacks it stops | Limits to know |
|---|---|---|---|
| **Token Protection** | Cryptographically binds a token to the **hardware key (TPM) of the device it was issued to**. A stolen token injected into another PC is rejected because that device's key is missing | Token replay | Platform and app support is limited (starting mainly with native apps on registered Windows devices). Check Microsoft's current support before rolling out |
| **Require compliant device** | Only issues tokens to company devices enrolled in an MDM such as Intune and meeting its security baseline | Sign-ins from the attacker's proxy servers and personal PCs | You'll need a separate policy for personal devices (BYOD) |
| **Block device code flow** | Blocks device code sign-in with the Conditional Access **authentication flows** condition | Device code phishing | Exempt devices that genuinely need it (e.g. meeting-room kit) via a separate group |
| **Continuous Access Evaluation (CAE)** | When something important happens — account disabled, password changed, sessions revoked — supporting apps (Exchange, SharePoint, Teams, etc.) re-check tokens **almost in real time** | Revoked tokens staying usable until they expire | In apps without CAE support, an existing access token can stay valid until it expires (usually 60–90 minutes) |
| **Enforce phishing-resistant MFA** | Use Conditional Access **authentication strength** to allow only FIDO2, Windows Hello or certificates | AiTM | Needs a plan to get security keys or passkeys to every staff member |

### 4.3. Help desk controls against deepfake vishing { #helpdesk-controls }

- **A voice isn't proof of identity (Zero Trust Voice):** don't use anything that can be found online or through OSINT — voice, employee ID, date of birth, manager's name — to confirm identity.
- **Out-of-band (OOB) verification:** for MFA reset requests, require ① a ticket → ② the **help desk calling back on the number in the HR system**, or cross-approval from the person's direct manager over internal chat → ③ a video call with ID if needed. Calling back "the number the caller gave you" isn't verification.
- **Separate high-risk accounts:** take MFA reset rights for executives and global admins away from the general Tier 1 help desk and put them behind a separate approval process.
- **Monitor TAP issuance:** alert on TAP issuance and new MFA registration events in the Entra audit logs.

!!! abstract "Part 1 key takeaway"
    Stop AiTM with **FIDO2**, device code phishing by **blocking device code flow**, and help desk deception with **out-of-band verification**. Then, in case something gets through, make stolen tokens less useful with **Token Protection, compliant devices and CAE**.

---

## Part 2: Telemetry analysis, detection rules and response (Deep Blue Layer) { #part-2 }

## 5. Core telemetry for identity threat detection (ITDR) { #itdr-telemetry }

**ITDR (Identity Threat Detection and Response)** is the discipline of detecting and responding to attacks on identity — accounts, tokens and MFA. When a SOC analyst chases AiTM and token theft, the first thing to look at is **linkable identifiers**: the IDs that tie several log entries to "the same sign-in".

!!! info "Why SessionId matters"
    In Entra ID, every token refresh and app access that follows a sign-in carries **the same `SessionId`**. When an attacker uses a stolen cookie, **the victim's `SessionId` shows up on the attacker's activity too**. So looking for "IP, ASN or browser suddenly changing within one SessionId" exposes token replay.

| Platform | Key log sources | Fields to watch | What to look for |
|---|---|---|---|
| **Microsoft Entra ID** | `SigninLogs` (sign-ins a user does directly)<br>`AADNonInteractiveUserSignInLogs` (apps refreshing tokens in the background)<br>`AuditLogs` (setting changes such as MFA or device registration) | `SessionId`, `UniqueTokenIdentifier`, `AutonomousSystemNumber`, `IPAddress`, `UserAgent`, `DeviceDetail.isCompliant`, `AuthenticationProtocol` | Is the same `SessionId` used within a short time from a different ASN (data centre → residential) or a different OS/browser? |
| **Okta** | System Log | `authenticationContext.externalSessionId`, `client.ipAddress`, `securityContext.asNumber`, `eventType` (`user.session.start`, `user.mfa.factor.activate`) | Sudden IP/ASN changes within one session; new MFA factor registered straight after sign-in |
| **Exchange Online** | Unified audit log (`OfficeActivity` in Sentinel) | `Operation` (`New-InboxRule`, `Set-InboxRule`), `Parameters` (`MoveToFolder`, `MarkAsRead`, `DeleteMessage`) | Was a hiding rule created within 10–30 minutes of a suspicious sign-in? |

!!! warning "Don't skip the non-interactive log"
    When an attacker reads mail with a stolen token, no person goes through a sign-in screen, so the record often lands in **`AADNonInteractiveUserSignInLogs`** rather than `SigninLogs`. Always look at both tables together.

## 6. Telemetry and detection rule artefacts { #artifacts }

### 6.1. Mock compromise logs (Entra ID + Exchange Online) { #log-sample }

After the victim (`alex.kim@corp.com.au`) falls for AiTM phishing, the sequence is **① sign-in from a data centre (Tier 1) → ② two minutes later, token replay with the same `SessionId` from a residential proxy (Tier 2) → ③ three minutes later, a malicious inbox rule is created**. (IPs are from reserved documentation ranges, and the logs are trimmed to the key fields for clarity.)

```json
[
  {
    "TimeGenerated": "2026-12-11T01:10:05Z",
    "LogType": "SigninLogs",
    "UserPrincipalName": "alex.kim@corp.com.au",
    "SessionId": "99a8b7c6-4411-4e22-8899-aabbccddeeff",
    "IPAddress": "203.0.113.44",
    "AutonomousSystemNumber": 9009,
    "ASName": "M247 (cloud VPS)",
    "Location": "NL",
    "UserAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0",
    "DeviceIsCompliant": false,
    "ResultType": "0"
  },
  {
    "TimeGenerated": "2026-12-11T01:12:18Z",
    "LogType": "AADNonInteractiveUserSignInLogs",
    "UserPrincipalName": "alex.kim@corp.com.au",
    "SessionId": "99a8b7c6-4411-4e22-8899-aabbccddeeff",
    "IPAddress": "198.51.100.91",
    "AutonomousSystemNumber": 1221,
    "ASName": "Telstra (residential)",
    "Location": "AU",
    "UserAgent": "Mozilla/5.0 (X11; Linux x86_64) Firefox/132.0",
    "DeviceIsCompliant": false,
    "ResultType": "0"
  },
  {
    "TimeGenerated": "2026-12-11T01:15:40Z",
    "LogType": "OfficeActivity",
    "UserId": "alex.kim@corp.com.au",
    "ClientIP": "198.51.100.91",
    "Operation": "New-InboxRule",
    "Parameters": [
      { "Name": "Name", "Value": "." },
      { "Name": "SubjectOrBodyContainsWords", "Value": "invoice;wire;security" },
      { "Name": "MarkAsRead", "Value": "True" },
      { "Name": "MoveToFolder", "Value": "RSS Feeds" }
    ]
  }
]
```

**How to read it: three logs, one story**

| Clue | Log 1 | Log 2 | What it means |
|---|---|---|---|
| `SessionId` | `99a8…` | **Same** | The same sign-in session carried on |
| ASN | 9009 (M247, data centre) | 1221 (Telstra, home) | Data centre to someone's house in two minutes? |
| Country | NL | AU | Netherlands to Australia in two minutes? |
| UserAgent | Windows / Chrome | **Linux / Firefox** | The whole OS and browser changed |
| Compliant device | false | false | Not a company-managed device |

Then in log 3, **the same IP as log 2** creates an inbox rule. It's named something inconspicuous like `.`, and it marks payment- and security-related mail as read and hides it in the RSS folder. It's the classic **AiTM → token replay → BEC set-up** chain.

### 6.2. Microsoft Sentinel KQL detection queries { #kql }

**KQL (Kusto Query Language)** is the query language used in Microsoft Sentinel and Defender. It filters data top to bottom through pipes (`|`), so you can read it much like Splunk SPL.

#### ① Token replay and cross-tier ASN pivot (core AiTM rule) { #kql-token-replay }

Finds sessions where the same `SessionId` was used within 30 minutes from different ASNs and different browsers/OSs, including at least one unmanaged device.

!!! info "Fixes to the original query"
    - `DeviceDetail` is structured (dynamic) in `SigninLogs` but a string in `AADNonInteractiveUserSignInLogs`. A plain `union` of the two splits the column into `DeviceDetail_dynamic` and `DeviceDetail_string`, so the original `DeviceDetail.isCompliant` came back empty. Each table is now normalised to the same shape before the union.
    - The original `CompliantStates has "false"` missed sign-ins with no device information at all (e.g. personal PCs). It now checks "is there any value other than compliant (`true`)?".

```kql
let lookback = 1h;
let Interactive = SigninLogs
    | where TimeGenerated > ago(lookback)
    | project TimeGenerated, UserPrincipalName, SessionId, ResultType,
              AutonomousSystemNumber, IPAddress, UserAgent,
              IsCompliant = tostring(DeviceDetail.isCompliant);
let NonInteractive = AADNonInteractiveUserSignInLogs
    | where TimeGenerated > ago(lookback)
    | project TimeGenerated, UserPrincipalName, SessionId, ResultType,
              AutonomousSystemNumber, IPAddress, UserAgent,
              IsCompliant = tostring(parse_json(DeviceDetail).isCompliant);
union Interactive, NonInteractive
| where ResultType == "0"
| where isnotempty(SessionId)
| summarize
    DistinctASNs = dcount(AutonomousSystemNumber),
    ASNList = make_set(AutonomousSystemNumber),
    IPList = make_set(IPAddress),
    DistinctUAs = dcount(UserAgent),
    UAList = make_set(UserAgent),
    CompliantStates = make_set(IsCompliant),
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated)
    by UserPrincipalName, SessionId
| where DistinctASNs >= 2 and DistinctUAs >= 2
| where datetime_diff('minute', LastSeen, FirstSeen) <= 30
| where array_length(set_difference(CompliantStates, dynamic(["true"]))) > 0
| project FirstSeen, LastSeen, UserPrincipalName, SessionId, ASNList, IPList, UAList, CompliantStates
```

| Step | What it does |
|---|---|
| `let Interactive` / `let NonInteractive` | Pull only the needed columns from each sign-in table and normalise device compliance to the same type (string) |
| `union` | Combine the two tables |
| `ResultType == "0"` | Successful sign-ins only (`0` = success) |
| `summarize ... by UserPrincipalName, SessionId` | Group **per user and session** and work out the ASN count, browser count, device states and first/last times |
| `DistinctASNs >= 2 and DistinctUAs >= 2` | Only sessions where **both** network and browser changed |
| `datetime_diff(...) <= 30` | Only changes within 30 minutes |
| `set_difference(...)` | Only sessions that include at least one non-compliant sign-in |

#### ② OAuth device code sign-ins { #kql-device-code }

```kql
SigninLogs
| where TimeGenerated > ago(24h)
| where AuthenticationProtocol == "deviceCode"
| where ResultType == "0"
| project TimeGenerated, UserPrincipalName, IPAddress, AutonomousSystemNumber,
          AppDisplayName, SessionId, Location
```

Device code sign-ins should be **rare in normal use**. If you get results, check ① whether the user genuinely uses meeting-room devices or CLI tools (e.g. `az login --use-device-code`), and ② whether the same `SessionId` was used from an unfamiliar IP straight afterwards. If you've blocked device code flow, this query becomes a check that the block is actually holding.

#### ③ Hiding inbox rules { #kql-inbox-rule }

```kql
OfficeActivity
| where TimeGenerated > ago(1d)
| where Operation in ("New-InboxRule", "Set-InboxRule", "UpdateInboxRules")
| extend P = tostring(Parameters)
| where P has_any ("RSS Feeds", "RSS Subscriptions", "Conversation History", "Deleted Items")
     or (P has "MarkAsRead" and P has "True")
     or P has "DeleteMessage"
| project TimeGenerated, UserId, ClientIP, Operation, P
```

### 6.3. Splunk SPL query (session hijack + malicious inbox rule correlation) { #spl }

!!! info "Fixes to the original query"
    The original joined sign-in logs and Exchange audit logs on `SessionId`, but Exchange inbox rule events don't carry the same `SessionId` as Entra sign-ins, so the two never linked up. Its `asn_count >= 2 OR inbox rule` condition also fired whenever anyone created an ordinary rule. The version below groups by **user and time range**, and alerts only when there's a session anomaly **and** an inbox rule.

```spl
(index=azure sourcetype="azure:aad:signin") OR
(index=o365 sourcetype="o365:management:activity" Operation IN ("New-InboxRule","Set-InboxRule"))
earliest=-1h
| eval user=lower(coalesce(userPrincipalName, UserPrincipalName, UserId))
| eval is_signin=if(sourcetype=="azure:aad:signin", 1, 0)
| eval asn=coalesce(autonomousSystemNumber, AutonomousSystemNumber)
| eval ua=coalesce(userAgent, UserAgent)
| stats dc(eval(if(is_signin==1, asn, null()))) as asn_count,
        dc(eval(if(is_signin==1, ua, null()))) as ua_count,
        values(eval(if(is_signin==1, asn, null()))) as asns,
        sum(eval(if(is_signin==0, 1, 0))) as rule_count,
        values(Parameters{}.Value) as rule_values
        by user
| where asn_count>=2 AND ua_count>=2 AND rule_count>=1
| table user, asn_count, asns, ua_count, rule_count, rule_values
```

!!! warning "Field names vary by environment"
    The index, sourcetype and field names (`userPrincipalName` vs `properties.userPrincipalName`, etc.) depend on which add-on you use to bring Entra logs into Splunk. The query above shows the **structure**, so run `| head 5` in your own environment first to check the real field names.

### 6.4. Sigma rule — stealthy malicious inbox rules { #sigma }

!!! info "Fixes to the original rule"
    The date now uses the current `YYYY-MM-DD` format, the tag uses the current notation (`attack.defense-evasion`), and the matching technique ID (`T1564.008`, Email Hiding Rules) has been added. A `DeleteMessage` condition has also been added.

```yaml
title: Suspicious Exchange Online Inbox Rule Hiding Security or Financial Emails
id: 3f8e1a2b-9c4d-4f5e-8a1b-2c3d4e5f6a7b
status: experimental
description: |
    Detects inbox rules that mark messages as read, delete them, or move them to
    rarely viewed folders such as RSS Feeds or Conversation History. Attackers
    commonly create these after an AiTM compromise to hide replies about payments
    or security alerts.
references:
    - https://attack.mitre.org/techniques/T1564/008/
author: BlueTeam SOC Course
date: 2026-12-11
tags:
    - attack.defense-evasion
    - attack.t1564.008
logsource:
    product: m365
    service: exchange
detection:
    selection_op:
        Operation:
            - 'New-InboxRule'
            - 'Set-InboxRule'
    selection_hide:
        Parameters|contains:
            - 'MarkAsRead'
            - 'DeleteMessage'
            - 'RSS Feeds'
            - 'RSS Subscriptions'
            - 'Conversation History'
            - 'Deleted Items'
    condition: selection_op and selection_hide
falsepositives:
    - Users filing newsletters or notifications into folders they rarely read
level: high
```

### 6.5. False positive tuning tips { #fp-tuning }

| Cause | Why it trips | How to tune |
|---|---|---|
| **Office Wi-Fi ↔ 4G/5G switch** | The ASN changes within the same session | If the device is company-managed (`isCompliant == true`) and the browser and OS stay the same, treat it as normal movement and exclude it |
| **Turning the company VPN on and off** | The ASN changes to the VPN exit's | Register the company VPN exit IP range as a trusted named location and exclude it |
| **Browser version updates** | The UserAgent string changes slightly | Compare only "OS + browser family", not version numbers |
| **Newsletter rules** | `MarkAsRead` + move to another folder | Check whether the rule's keywords relate to payments or security (`invoice`, `payment`, `bank`, `security`, `password`) and whether there was a suspicious sign-in just before |

!!! tip "When three things line up, confidence jumps"
    When **an ASN change + a browser/OS change + an unmanaged device** all appear in one session, it's very hard to explain as normal use. If that's followed by **a hiding inbox rule or a new MFA registration straight after sign-in**, move to response immediately. No combination is ever 100% certain, though, so it's wise to pair the response in section 8 with a check-in with the user over another channel (a phone call).

---

## 7. Lab guide (Lab 2): hunting AiTM session theft in logs { #lab-2 }

!!! danger "Safety rules"
    This lab sends nothing to any real sign-in server. You'll build **mock logs (data in JSON-like form)** on your own PC and use a Python detection script to find the compromised account — a blue team analysis exercise.

### Lab goal { #lab-goal }

Analyse logs for two normal users (one of whom triggers a false positive by switching networks) and one AiTM victim, **pick out only the compromised account**, and then **link it to a hiding inbox rule**.

### What you need { #lab-prereqs }

Just Python 3 — no extra packages.

```bash
python3 --version
```

### Step 1: write the detection script (`lab2_itdr_hunt.py`) { #lab-step-1 }

```python
"""Lab 2: hunt for AiTM token replay in mock sign-in logs (benign, offline)."""
from collections import defaultdict
from datetime import datetime, timedelta

# 1. Mock sign-in logs: normal user, network switch (false-positive trap), AiTM victim
signins = [
    # [Normal] office network, managed laptop
    {"ts": "09:00:01", "user": "alice@corp.com", "sid": "S-101", "asn": 1221, "ua": "Win11/Chrome", "compliant": True},
    {"ts": "09:05:10", "user": "alice@corp.com", "sid": "S-101", "asn": 1221, "ua": "Win11/Chrome", "compliant": True},

    # [Normal, looks suspicious] managed laptop switches to a phone hotspot:
    # the ASN changes, but the device is managed and the browser is identical
    {"ts": "09:10:00", "user": "bob@corp.com", "sid": "S-202", "asn": 1221, "ua": "MacOS/Safari", "compliant": True},
    {"ts": "09:12:30", "user": "bob@corp.com", "sid": "S-202", "asn": 4804, "ua": "MacOS/Safari", "compliant": True},

    # [AiTM compromise] cloud VPS (ASN 9009) sign-in, then 2 minutes later the same
    # session from a residential proxy (ASN 1221) with a different OS/browser, unmanaged
    {"ts": "09:15:00", "user": "alex.kim@corp.com", "sid": "S-999", "asn": 9009, "ua": "Win10/Chrome", "compliant": False},
    {"ts": "09:17:15", "user": "alex.kim@corp.com", "sid": "S-999", "asn": 1221, "ua": "Linux/Firefox", "compliant": False},
]

# Mock Exchange audit events (inbox rules)
mailbox_events = [
    {"ts": "09:40:00", "user": "alice@corp.com", "op": "New-InboxRule",
     "params": {"From": "newsletter@shop.example", "MoveToFolder": "Newsletters"}},
    {"ts": "09:20:40", "user": "alex.kim@corp.com", "op": "New-InboxRule",
     "params": {"SubjectOrBodyContainsWords": ["invoice", "wire", "security"],
                "MarkAsRead": True, "MoveToFolder": "RSS Feeds"}},
]

HIDE_FOLDERS = {"RSS Feeds", "RSS Subscriptions", "Deleted Items", "Conversation History", "Archive"}


def t(hhmmss):
    return datetime.strptime(hhmmss, "%H:%M:%S")


# 2. Group sign-ins by SessionId
sessions = defaultdict(lambda: {"user": "", "asns": set(), "uas": set(),
                                "compliant": set(), "first": None, "last": None})
for log in signins:
    s = sessions[log["sid"]]
    s["user"] = log["user"]
    s["asns"].add(log["asn"])
    s["uas"].add(log["ua"])
    s["compliant"].add(log["compliant"])
    ts = t(log["ts"])
    s["first"] = ts if s["first"] is None else min(s["first"], ts)
    s["last"] = ts if s["last"] is None else max(s["last"], ts)

print("=== Step 1: SessionId correlation ===")
suspects = {}
for sid, d in sessions.items():
    asn_changed = len(d["asns"]) >= 2
    ua_changed = len(d["uas"]) >= 2
    unmanaged = False in d["compliant"]
    within_30m = (d["last"] - d["first"]) <= timedelta(minutes=30)
    if asn_changed and ua_changed and unmanaged and within_30m:
        suspects[d["user"]] = d
        print(f"[HIGH] Possible token replay (AiTM): {d['user']} ({sid})")
        print(f"       ASNs={sorted(d['asns'])}  UAs={sorted(d['uas'])}")
    elif asn_changed:
        print(f"[INFO] {d['user']} ({sid}): ASN changed, but managed device and same browser -> filtered out")
    else:
        print(f"[OK]   {d['user']} ({sid}): nothing unusual")

# 3. Did a hiding inbox rule follow within 30 minutes of the suspicious session?
print("\n=== Step 2: inbox rule correlation ===")
for ev in mailbox_events:
    p = ev["params"]
    hides = p.get("MarkAsRead") is True or p.get("MoveToFolder") in HIDE_FOLDERS
    d = suspects.get(ev["user"])
    if d and hides and timedelta(0) <= t(ev["ts"]) - d["last"] <= timedelta(minutes=30):
        gap = int((t(ev["ts"]) - d["last"]).total_seconds() // 60)
        print(f"[CRITICAL] {ev['user']}: hiding inbox rule {gap} min after token replay")
        print(f"           keywords={p.get('SubjectOrBodyContainsWords')}  folder={p.get('MoveToFolder')}")
        print("           Action: disable account, revoke sessions, remove rogue MFA/devices, delete rule")
    else:
        print(f"[OK]   {ev['user']}: {ev['op']} -> folder '{p.get('MoveToFolder')}' (not linked to a suspicious session)")
```

**How the code is laid out**

| Part | What it does | In a real SOC |
|---|---|---|
| `signins` list | Six sign-in records (three users) | `SigninLogs` + `AADNonInteractiveUserSignInLogs` |
| `mailbox_events` list | Two inbox rule creations | `OfficeActivity` |
| Grouping into `sessions` | Collects ASNs, browsers, device states and times per SessionId | KQL `summarize ... by SessionId` |
| Step 1 verdict | ASN change + browser change + unmanaged device + within 30 minutes → HIGH | Query ① in section 6.2 |
| Step 2 verdict | A hiding rule within 30 minutes for a HIGH user → CRITICAL | SPL correlation in section 6.3 |

### Step 2: run it { #lab-step-2 }

```bash
python3 lab2_itdr_hunt.py
```

### Step 3: output and analysis { #lab-step-3 }

When you run it, you'll get this output:

```text
=== Step 1: SessionId correlation ===
[OK]   alice@corp.com (S-101): nothing unusual
[INFO] bob@corp.com (S-202): ASN changed, but managed device and same browser -> filtered out
[HIGH] Possible token replay (AiTM): alex.kim@corp.com (S-999)
       ASNs=[1221, 9009]  UAs=['Linux/Firefox', 'Win10/Chrome']

=== Step 2: inbox rule correlation ===
[OK]   alice@corp.com: New-InboxRule -> folder 'Newsletters' (not linked to a suspicious session)
[CRITICAL] alex.kim@corp.com: hiding inbox rule 3 min after token replay
           keywords=['invoice', 'wire', 'security']  folder=RSS Feeds
           Action: disable account, revoke sessions, remove rogue MFA/devices, delete rule
```

| User | Result | Why |
|---|---|---|
| alice | Normal | Same network, same browser, company device. Her newsletter rule isn't linked to a suspicious session |
| bob | **Filtered out as a false positive** | The ASN changed, but it's a managed device and the browser is unchanged → a hotspot switch |
| alex.kim | **CRITICAL** | Data-centre → home ASN, Windows/Chrome → Linux/Firefox, unmanaged device, then three minutes later a rule hiding payment and security mail |

### Step 4: try changing it (homework) { #lab-step-4 }

1. Change bob's second record to `"ua": "Linux/Firefox", "compliant": False` and run it again. What happens? Think about how you'd tell this apart from a real compromise in practice.
2. If you change the time of alex.kim's inbox rule to `"09:55:00"`, the CRITICAL disappears. Why? What are the pros and cons of widening the window from 30 to 60 minutes?
3. Add an event such as `"op": "Set-InboxRule"`, `"params": {"DeleteMessage": True}` to `mailbox_events`, and change the `hides` condition so it gets detected.

---

## 8. SOC first-response playbook for a confirmed compromise { #containment }

Once an AiTM or device code phishing compromise is confirmed, **a password change on its own is never enough**. The attacker holds **tokens** and **persistence**, not just the password.

!!! info "Change from the original order"
    The original order was "revoke sessions → remove MFA → reset password". But if the attacker knows the password and has a rogue MFA method registered, there's a **window to sign straight back in** right after the sessions are cut. So the order now **blocks sign-in to the account first**, cleans up, and re-enables it at the end.

| Step | Action | Example (Microsoft Graph PowerShell / Exchange Online PowerShell) | Why |
|---|---|---|---|
| 1 | **Block sign-in** | `Update-MgUser -UserId $upn -AccountEnabled:$false` | So the attacker can't sign in again while you clean up |
| 2 | **Revoke all sessions and refresh tokens** | `Revoke-MgUserSignInSession -UserId $upn` | Invalidates stolen cookies and tokens. Access tokens in apps without CAE can last until they expire (usually 60–90 minutes) |
| 3 | **Remove rogue MFA methods and devices** | Use `Get-MgUserAuthenticationMethod -UserId $upn` and `Get-MgUserRegisteredDevice -UserId $upn` to find anything added after the compromise, then delete it | Takes away the attacker's "spare keys" |
| 4 | **Reset the password** | Set a strong temporary password and force a change at next sign-in | Invalidates the password the attacker knows |
| 5 | **Clean up persistence** | `Get-InboxRule -Mailbox $upn` → `Remove-InboxRule`; check external forwarding via the `ForwardingSmtpAddress` and `DeliverToMailboxAndForward` values from `Get-Mailbox $upn`; revoke enterprise app (OAuth) consents | Removes anything that survives a password change |
| 6 | **Scope the damage (BEC and onward spread)** | Pull sent mail (`Sent Items`) and SharePoint/OneDrive files viewed or downloaded during the compromise from the audit logs | So you can quickly warn suppliers and colleagues who received impersonation emails |
| 7 | **Re-enable and re-register phishing-resistant MFA** | After out-of-band identity verification, register FIDO2/passkeys, then monitor closely for one to two weeks | So the same trick doesn't work twice |

!!! tip "If you automate it with SOAR"
    A common pattern is to run steps 1–2 (block and revoke) **automatically** when a high-fidelity detection fires, and steps 3–7 after an analyst confirms — a **human-in-the-loop** design. Automatic blocking is fast, but a false positive locks a legitimate employee out of their work.

!!! abstract "Part 2 key takeaway"
    **Group by SessionId → check whether ASN, browser and device state all change at once → look for an inbox rule or MFA registration straight after.** Once a compromise is confirmed: **block → revoke → remove spare keys → reset password → clean up → scope the damage → re-enable.**

---

## 9. Wrap-up: scenario quiz { #quiz }

**Q1. A staff member used both SMS OTP and app push (number matching) MFA, but their account was still taken over through an AiTM reverse proxy. What's the most effective MFA method to stop this cryptographically, and why?**

- A) Lengthen SMS codes from six to eight digits.
- B) Adopt FIDO2 / WebAuthn (passkeys). The browser puts the domain being visited (`origin`) into the signed data, so no signature is produced on a phishing domain.
- C) Shorten the password change cycle to 30 days.
- D) Add three security questions (mother's maiden name, etc.) at sign-in.

**Q2. In Entra ID logs, the `SessionId` stays the same while, within two minutes, the ASN changes from `M247` (data centre) to `Telstra` (home) and the `UserAgent` changes from `Windows/Chrome` to `Linux/Firefox`. Both sign-ins are from unmanaged devices. Which attack does this most strongly suggest?**

- A) A simple brute-force attack
- B) An employee's normal switch from office Wi-Fi to 5G
- C) Session token theft and replay using a two-tier AiTM infrastructure
- D) SQL injection

**Q3. For an account with a confirmed AiTM compromise, a junior analyst only changed the password and closed the ticket. Why is this dangerously incomplete?**

- A) Stolen session tokens may not be invalidated straight away, and any rogue MFA device or hiding inbox rule the attacker set up is still there for them to get back in.
- B) Changing the password automatically reboots the mail server.
- C) Password changes aren't recorded in the audit log.
- D) FIDO2 security keys are reset automatically.

**Q4. A company gave every staff member a FIDO2 security key. Even so, one employee fell for an email asking them to "enter your Teams meeting code at microsoft.com/devicelogin" and lost their account. What's the most effective extra measure?**

- A) Swap the FIDO2 keys for a more expensive model.
- B) Block device code flow with the Conditional Access authentication flows condition, exempting only devices that genuinely need it.
- C) Block the microsoft.com domain in the URL filter.
- D) Tell staff to use longer passwords.

**Q5. The help desk gets a call in the CFO's voice: "I've lost my phone while travelling — please reset my MFA." The caller ID shows the CFO's mobile number. What's the most appropriate response?**

- A) The voice and number match, so reset it straight away.
- B) Ask for their employee ID and date of birth, and reset it if they match.
- C) Hang up and verify out of band — call back on the number in the HR system or get cross-approval from their direct manager — before acting. For an executive account, hand it to the separate approval process.
- D) Text them a Temporary Access Pass (TAP).

??? success "Answers and explanations (expand)"
    **Q1 answer: B**
    FIDO2/WebAuthn origin binding means that even if the user is fooled by a phishing site, the browser and security key detect the domain mismatch and don't produce a signature, so the AiTM proxy has nothing to relay.
    *Why not the others:* A, C and D are all things a user can type into a phishing site, which the proxy can relay as-is.

    **Q2 answer: C**
    The same session moving from a data centre (Tier 1 kit relay) to a residential proxy (Tier 2 operator), with the OS and browser changing too, is the classic AiTM token replay pattern.
    *Why not the others:* B normally happens on a company-managed device with the same browser. A and D have nothing to do with session reuse.

    **Q3 answer: A**
    The attacker holds tokens and persistence, not just the password. The response has to run **block sign-in → revoke sessions → remove rogue MFA/devices → reset password → clean up inbox rules and OAuth apps → scope the damage → re-enable**.
    *Why not the others:* B, C and D aren't true.

    **Q4 answer: B**
    In device code phishing the victim signs in on the real Microsoft site, so FIDO2 passes as normal. Blocking the flow itself is the most reliable fix.
    *Why not the others:* A makes no difference in principle. C would bring normal work to a halt. D has nothing to do with this attack.

    **Q5 answer: C**
    Voices and caller IDs can both be faked, and employee IDs and birthdates can be found through OSINT. The point is to re-check through a channel the attacker doesn't control.
    *Why not the others:* A and B fall straight to deepfakes and spoofing. D is like handing the attacker the right to register their own MFA.

## Appendix A. Glossary { #glossary }

| Term | Plain explanation |
|---|---|
| **AiTM (Adversary-in-the-Middle)** | An attack that sits between the victim and the real server, relaying sign-in and stealing the session cookie |
| **ASN** | A number identifying the telco or company an IP address belongs to |
| **BEC (business email compromise)** | Email fraud that impersonates a supplier or executive to get money transferred |
| **CAE (Continuous Access Evaluation)** | Lets supporting apps re-check tokens almost in real time when something important changes, such as an account being disabled |
| **Conditional Access** | An Entra feature that allows or blocks sign-in based on conditions (device, location, risk, etc.) |
| **Device code flow** | An OAuth standard (RFC 8628) letting devices with awkward input, like TVs, sign in by having a code entered on another device |
| **FIDO2 / WebAuthn / passkeys** | Phishing-resistant sign-in using public-key cryptography and origin binding |
| **IdP** | The identity server that handles sign-in (Entra ID, Okta, etc.) |
| **ITDR** | The discipline of detecting and responding to attacks on identity (accounts, tokens, MFA) |
| **KQL** | The query language used in Microsoft Sentinel and Defender |
| **OOB (out-of-band) verification** | Confirming someone's identity through a different channel from the one the request came in on |
| **PhaaS** | Phishing kits sold as a subscription service |
| **PRT (Primary Refresh Token)** | A device master token issued to Entra-registered devices |
| **Quishing** | Phishing with QR codes |
| **SEG** | A secure email gateway that checks mail for threats before delivery |
| **SessionId** | An ID attached to everything that follows from a single sign-in |
| **SOAR** | A platform that automates security response steps |
| **TAP (Temporary Access Pass)** | A temporary passcode in Entra that allows a new MFA device to be registered |
| **Token Protection** | Binds tokens to the hardware key of the device they were issued to, so they can't be used elsewhere |
| **Token replay** | Using a stolen session cookie or token from the attacker's own device |
| **Vishing** | Phishing over the phone |

## Appendix B. Instructor guide (90 minutes) { #instructor-guide }

| Time | Content | Notes |
|---|---|---|
| 0–10 min | Section 0 terms, section 1 "log in, not break in", apartment analogy | Read the terms table together first |
| 10–25 min | Section 2 social engineering (thread hijacking, quishing, deepfake vishing) | Ask: "How does our help desk confirm who's calling?" |
| 25–45 min | Section 3 AiTM, device code, persistence | Pause at step ⑩ of the AiTM figure: "MFA succeeded, so how did they get in?" |
| 45–60 min | Section 4 prevention (FIDO2, Conditional Access, help desk) | Stress that FIDO2 doesn't stop device code phishing |
| 60–75 min | Sections 5–6 telemetry and detection rules | Read the three logs in 6.1 together as a table |
| 75–85 min | Lab 2 (Steps 1–3) | Python only; set Step 4 as homework |
| 85–90 min | Section 8 response order, quiz | Use Q3 to revise the response order |

## References { #references }

- [Microsoft Learn — Conditional Access: Authentication flows (device code flow)](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-authentication-flows)
- [Microsoft Learn — Token protection in Conditional Access](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-token-protection)
- [Microsoft Learn — Continuous access evaluation](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-continuous-access-evaluation)
- [Microsoft Learn — Revoke-MgUserSignInSession](https://learn.microsoft.com/en-us/powershell/module/microsoft.graph.users.actions/revoke-mgusersigninsession)
- [Microsoft Security Blog — Storm-2372 conducts device code phishing campaign (Feb 2025)](https://www.microsoft.com/en-us/security/blog/2025/02/13/storm-2372-conducts-device-code-phishing-campaign/)
- [IETF RFC 8628 — OAuth 2.0 Device Authorization Grant](https://datatracker.ietf.org/doc/html/rfc8628)
- [W3C — Web Authentication (WebAuthn)](https://www.w3.org/TR/webauthn-3/)
- [MITRE ATT&CK T1557 — Adversary-in-the-Middle](https://attack.mitre.org/techniques/T1557/)
- [MITRE ATT&CK T1564.008 — Email Hiding Rules](https://attack.mitre.org/techniques/T1564/008/)
