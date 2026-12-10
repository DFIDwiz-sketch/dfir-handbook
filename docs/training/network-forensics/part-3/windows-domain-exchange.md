---
title: "3.8 — Windows domain traffic and Exchange/Outlook"
tags:
  - training
  - network-forensics
  - windows
  - kerberos
  - exchange
---

# 3.8 — Windows domain traffic and Exchange/Outlook { #windows-domain-exchange }

!!! abstract "Scope of this lesson"
    - The difference between a domain and a workgroup, and the conversations a domain PC has with the domain controller (DNS SRV, CLDAP, Kerberos, LDAP, SMB, RPC)
    - Reading Kerberos on the network: who (cname) asked for what (sname), with which error (25, 24 …) and which encryption type (23 = RC4)
    - When NTLM is used instead, and what's left in plaintext in NTLM messages
    - Re-enacting "an ordinary morning" and "Wednesday night" on a practice domain (Samba AD) and comparing them in tshark and Zeek (tested)
    - How the same activity is recorded in Windows events on the domain controller (4768, 4769, 4771, 4776, 4624, 5140)
    - Outlook and Exchange: why MAPI over HTTP, Outlook Anywhere, OWA, EWS and ActiveSync all look like plain HTTPS on the network, and how server logs tell them apart
    - [Changed] RC4 and NTLMv1 being retired, Outlook Anywhere on its way out, and the new Outlook

!!! note "Lab environment and notation"
    **(Actual output)** was produced in this working environment (Ubuntu 24.04) in the early hours of 2026-12-10 (KST). Three Linux network namespaces joined by one bridge stand in for three computers. The domain controller `dc01` (`10.10.1.10`) is a Samba 4.19.5 Active Directory domain controller; the user PCs `pc15` (`10.10.6.15`) and `pc23` (`10.10.6.23`) used MIT Kerberos 1.20.1, `ldapsearch` from OpenLDAP 2.6.10, and `smbclient`, `rpcclient` and `net` from Samba 4.19.5. Capture used dumpcap 4.2.2, and analysis used tshark 4.2.2 and Zeek 9.0.1 (the official Docker image). The domain `corp.example`, the accounts and the passwords were all made up for practice, and the case is **(Hypothetical)**. Because the domain is built with Samba rather than Windows, I point out the differences from a Windows domain as they come up. Exchange wasn't run; the log lines in section 8 are **(Illustrative output)**.

## 1. Situation: LDAP on a Wednesday night { #situation }

**(Hypothetical)** Back to the company from [lesson 3.4](lab-visual-flow-analysis.md) and [lesson 3.5](lab-lateral-movement.md). At 21:05 on Wednesday, user PC `10.10.6.23` connected to port 389 on the domain controller (`10.10.1.10`) six times, getting back 80 KB to 400 KB each time. Straight afterwards it swept port 445 on several servers. A colleague looking at the flows with you isn't convinced: "PCs use LDAP all the time, don't they? What's odd about 389 and 445?"

Fair point. A domain-joined Windows PC talks to the domain controller all day long, so "it connected to this port" on its own tells you nothing. In this lesson we'll get to know what **a domain's normal conversations** look like, and what lets you pick out **what's different from normal** within the same ports. That company didn't keep packets, so we'll build a practice domain, re-enact an ordinary logon and something that resembles "Wednesday night", and read them as packets.

## 2. Why do we need this? { #why }

On a Windows corporate network, a large share of internal traffic is **domain business**. Logons, group policy, name lookups, account lookups and file sharing all go through the domain controller. Attackers love this route too. Once they have one account, they use it to query the directory, request service tickets and open shares. They move using the features and protocols already built into the operating system, with no special tools, so **ports and protocols alone won't separate them from normal work**.

So an investigator needs three things: ① the shape of normal conversations (who, when, how often, how big); ② which **fields stay in plaintext** in these protocols (account and service names in Kerberos, user and computer names in NTLM, DNS and CLDAP); and ③ **server-side records** to fill in what the network can't show (the domain controller's event logs). This lesson works through those three in turn.

## 3. Domains and workgroups { #domain-workgroup }

**Analogy: a block of flats with a building manager versus a street of detached houses.** A workgroup is the street of detached houses. Each house manages its own keys and its own guest list. To get into the house next door, you need a key its owner made for you. A domain is the block of flats with a building manager's office. The residents list and access rights are managed in one place by the manager's office, and each flat trusts "people the office has vouched for".

**Where the analogy breaks down.** A real domain's manager's office (the domain controller) doesn't hand out keys; it issues **time-limited tickets** (Kerberos, section 4.1). There can also be several offices, which keep replicating their lists to one another. If one goes down, another carries on.

**How it actually works.** Domain-joined computers leave logons, group policy and account checks to the domain controller. Account information lives in a directory database called Active Directory (AD), and computers find the domain controller through DNS, authenticate with Kerberos and query the directory with LDAP. Computers in a workgroup authenticate with their own local accounts (mostly NTLM), and find their neighbours using broadcast and multicast methods such as the NetBIOS name service, LLMNR and mDNS.

**What it means for an investigation.** In a company run as a domain, a **device that only behaves like a workgroup machine** is your cue to start asking questions. Whose device is it? It could be a personal laptop, a contractor's device or unmanaged kit. It isn't getting the domain's security policy, updates or antivirus management, which is a risk in itself. Conversely, if a domain PC's conversations with the domain controller suddenly stop, it could be a network fault, or a sign that someone is using that PC outside the domain.

## 4. Conversations between a domain PC and the domain controller { #dc-conversations }

Here are the conversations a domain PC has with the domain controller, grouped by purpose. Ports are the defaults.

| Purpose | Protocol | Port | Visible in plaintext | What it means for an investigation |
| --- | --- | --- | --- | --- |
| Finding the domain controller | DNS (SRV records) | UDP/TCP 53 | Query names such as `_ldap._tcp.dc._msdcs.<domain>` | Which domain the device is trying to belong to |
| "Are you there?" | CLDAP (LDAP over UDP) | UDP 389 | The whole query and response | Domain name, site, domain controller name |
| Authentication | Kerberos | TCP/UDP 88 | Account, service name, error codes, encryption type | Who tried to access what, and when (section 4.1) |
| Password changes | Kerberos kpasswd | TCP/UDP 464 | The fact that a request happened | When a password was changed |
| Directory lookups | LDAP | TCP 389 (636 for TLS) | Little beyond the authentication step after connecting (section 4.3) | Size and number of responses |
| Global catalogue | LDAP | TCP 3268 (3269 for TLS) | As above | Searches across the whole forest |
| Group policy, logon scripts | SMB | TCP 445 | File paths, when the session is only signed | `GPT.INI` and the like on the `SYSVOL` and `NETLOGON` shares |
| Calling remote management functions | DCE/RPC | TCP 135 then a dynamic port (49152–65535), or named pipes over SMB | Interface and operation names (if not encrypted) | Account lists (SAMR), replication requests (DRSUAPI) and so on |
| Keeping time | NTP (Windows Time) | UDP 123 | Everything | Kerberos fails if clocks drift by more than five minutes |
| PowerShell AD module | AD Web Services | TCP 9389 | Next to nothing | A trace of admin tools being used |

**Figure 1. What a domain PC does in the morning (based on this lesson's practice domain)**

```mermaid
sequenceDiagram
    participant P as User PC<br/>10.10.6.15
    participant D as Domain controller<br/>10.10.1.10
    P->>D: DNS: _ldap._tcp.dc._msdcs.corp.example SRV?
    D-->>P: dc01.corp.example:389
    P->>D: CLDAP: are you there? (UDP 389)
    D-->>P: Domain, site, DC name, roles
    P->>D: Kerberos AS-REQ (jkim)
    D-->>P: Error 25: pre-authentication required
    P->>D: AS-REQ + pre-authentication from the password
    D-->>P: AS-REP: TGT
    P->>D: TGS-REQ: a ticket for cifs/dc01, please
    D-->>P: TGS-REP: service ticket
    P->>D: SMB: read GPT.INI on SYSVOL
    P->>D: TGS-REQ: a ticket for ldap/dc01, please
    D-->>P: TGS-REP
    P->>D: LDAP: look up my own account (encrypted)
```

**What to look for:** **Before** any real work (SMB, LDAP), a Kerberos TGS request comes first every time. So collecting just the Kerberos records gives you a list of "which services this account tried to use". And **the first AS request ending in error 25 is normal**. The client first asks without pre-authentication, and the domain controller replies "come back with pre-authentication attached".

### 4.1 Kerberos at a glance { #kerberos }

**Analogy: a theme park wristband and ride tickets.** Once your identity is checked at the entrance ticket office, you get a **wristband** (a TGT, Ticket Granting Ticket). Each time you want a ride, you show the wristband at the ticket office and get a **ride ticket** for that ride (a service ticket). The ride attendant lets you on just by looking at the ride ticket, without ringing the ticket office.

**Where the analogy breaks down.** Anyone can read a real ride ticket, but a Kerberos service ticket is **encrypted with a key derived from that service account's password**. The service checks it's genuine by decrypting it with its own key. That's also a weakness. Any domain user can request a ticket for any service, take it away and **try passwords against it offline**. This is called Kerberoasting. It's especially risky when the service account's password is weak and the ticket is encrypted with the old RC4 method.

**How it works, and the fields you can see.** Kerberos messages mix encrypted and plaintext parts. These are the plaintext fields that matter to an investigator.

| Message | Number (`msg-type`) | Visible in plaintext |
| --- | --- | --- |
| AS-REQ / AS-REP | 10 / 11 | Account name (cname), realm, encryption types the client offers |
| TGS-REQ / TGS-REP | 12 / 13 | Requested service name (sname). The reply also has the account name and **the ticket's encryption type** |
| KRB-ERROR | 30 | Error code, account name, service name |

In a TGS request the account name sits inside the encrypted part, so the request alone doesn't tell you who it was. **The reply (TGS-REP)** carries the account name in plaintext. That's why this lesson picks out only replies and errors to read.

Common error codes (RFC 4120) and encryption type numbers:

| Code | Name | Meaning |
| --- | --- | --- |
| 6 | `KDC_ERR_C_PRINCIPAL_UNKNOWN` | No such account. Lots in a short time means account-name guessing |
| 13 | `KDC_ERR_BADOPTION` | Can't grant the requested option (e.g. delegation isn't allowed) |
| 18 | `KDC_ERR_CLIENT_REVOKED` | Account disabled or locked out |
| 23 | `KDC_ERR_KEY_EXPIRED` | Password expired |
| 24 | `KDC_ERR_PREAUTH_FAILED` | **Wrong password**. Lots means guessing |
| 25 | `KDC_ERR_PREAUTH_REQUIRED` | Come back with pre-authentication. **Usually normal** |
| 37 | `KRB_AP_ERR_SKEW` | Clocks too far apart |
| 52 | `KRB_ERR_RESPONSE_TOO_BIG` | Too big for UDP, try again over TCP |

For encryption types (`etype`) you'll mostly see **17** (AES128), **18** (AES256) and **23** (RC4-HMAC). 23 is an old method that's becoming rarer in today's domains (section 10), and **a record of a service ticket issued as 23** is a clue that should make you think of Kerberoasting.

### 4.2 NTLM: when Kerberos can't be used { #ntlm }

NTLM is a **challenge-response** method older than Kerberos. The client says "let's use NTLM" (NEGOTIATE), the server throws back a random value (CHALLENGE), and the client responds with a value derived from the password (AUTHENTICATE). These three messages don't open a connection of their own; they ride **inside** protocols such as SMB, HTTP and LDAP. For a domain account, the server checks with the domain controller whether the response is right.

The good news for investigators is that the final AUTHENTICATE message carries **the user name, domain name and client computer name in plaintext**. There's a catch too. The same message contains the response value derived from the password, which can be used for offline guessing. Treat a pcap containing NTLM as you would one containing passwords.

Domains normally use Kerberos, but drop down to NTLM in these cases: **connecting by IP address** (Kerberos finds a ticket by service name, and you can't build that name from an IP address), when the domain controller can't be reached, when logging on with a local account, and when the target has no registered service name (SPN). So "a PC that normally connects by name suddenly authenticated to several servers by IP address with NTLM" can also be a clue that a tool, not a person, was at work.

### 4.3 LDAP, RPC and SMB { #ldap-rpc-smb }

**LDAP** (Lightweight Directory Access Protocol) is the protocol for querying the directory. When Windows clients connect to a domain controller over LDAP, they normally authenticate with Kerberos and then apply **signing and encryption** to the rest of the conversation (SASL integrity and confidentiality protection). So on the network you can see "there was an LDAP connection and authentication began", and that's about it: **what was searched for (the filter) and what came back (the results) aren't visible**. What's left is the timing, the number of connections and the size of the responses. That's why lesson 3.4 focused on the response sizes in the flows (80–400 KB). The exception is **CLDAP**. The short UDP 389 queries used to find a domain controller are plaintext, so the filter and response are all visible.

**DCE/RPC** is a way of calling functions on another computer remotely. Either the client asks the endpoint mapper on TCP 135 "which port is this function on?" and then connects again on a high port, or it calls through a **named pipe** inside an SMB connection (e.g. `\pipe\samr`, `\pipe\lsarpc`, `\pipe\netlogon`). Account lookups (SAMR), domain information lookups (LSARPC) and replication between domain controllers (DRSUAPI) are all RPC. If a computer that **isn't** a domain controller sends a replication request (`DRSGetNCChanges`), that's what the attack that siphons off password hashes wholesale (DCSync) looks like, so it must be checked.

**SMB** is covered in detail in lesson 3.9. In domain business, PCs mostly read the `SYSVOL` share, which holds group policy files, and the `NETLOGON` share, which holds logon scripts. By default Windows rechecks group policy every 90 minutes (plus a random delay of 0–30 minutes), so short SMB connections reading `GPT.INI` repeat all day from every domain PC. When investigating, filtering out that repetition and looking at what's left is the first step.

## 5. Small example: an ordinary morning { #small-example }

### 5.1 Setting up the practice domain { #lab-setup }

**Goal.** Build a domain with one domain controller and two user PCs, and capture the ordinary morning tasks the user `jkim` does on `pc15`. In section 6 we'll add `pc23`'s "Wednesday night" to the same capture.

```bash
apt install samba samba-ad-dc krb5-user smbclient ldap-utils dnsutils libsasl2-modules-gssapi-mit
ip link add br-lab type bridge && ip link set br-lab up
mk() {   # one namespace = one computer
  ip netns add $1; ip link add $2 type veth peer name $2-br; ip link set $2 netns $1
  ip link set $2-br master br-lab; ip link set $2-br up
  ip -n $1 addr add $3/16 dev $2; ip -n $1 link set lo up; ip -n $1 link set $2 up
}
mk dc veth-dc 10.10.1.10; mk pc15 veth-pc 10.10.6.15; mk x23 veth-x 10.10.6.23
samba-tool domain provision --realm=CORP.EXAMPLE --domain=CORP --server-role=dc \
  --dns-backend=SAMBA_INTERNAL --host-name=dc01 --host-ip=10.10.1.10 --adminpass='Practice-Only-1' \
  --option='interfaces=lo veth-dc' --option='bind interfaces only=yes'
ip netns exec dc samba -i &
samba-tool user create jkim 'Practice-Only-2'
samba-tool user create yhan 'Practice-Only-4'
samba-tool user create svc-report 'Practice-Only-3'
samba-tool spn add MSSQLSvc/db01.corp.example:1433 svc-report
```

- `apt install …`: install Samba's domain controller and client tools, the MIT Kerberos client (`kinit`, `kvno`), and `ldapsearch` with its Kerberos authentication module.
- `ip link add br-lab type bridge`: create a virtual switch (a bridge). We capture on this bridge.
- The three `mk …` lines: a network namespace is a feature that creates **a separate network space** inside one Linux system. For each space we make a pair of virtual cables (veth), plug one end into the space and the other into the bridge, and give it an address. The end result looks like three computers plugged into one switch.
- `samba-tool domain provision …`: create the domain `corp.example` (NetBIOS name `CORP`) and the domain controller `dc01`. It uses Samba's built-in DNS and only listens on `veth-dc`.
- `ip netns exec dc samba -i &`: run Samba inside the domain controller's space.
- `samba-tool user create …`: create three practice accounts. `svc-report` is set up as the **service account** that runs a reporting database.
- `samba-tool spn add …`: attach the service name (SPN, Service Principal Name) `MSSQLSvc/db01.corp.example:1433` to `svc-report`. It means "the SQL service on port 1433 of db01 runs as this account", and makes it possible to request a service ticket by that name.

On top of that, I added A records for `db01` (`10.10.1.50`), `pc15` and `pc23` to DNS, and bulk-loaded 300 practice users and 40 computers (`PC01`–`PC40`) from an LDIF file so the directory wasn't too empty. Each of the two PC spaces has its own `resolv.conf` (DNS server = `10.10.1.10`), `krb5.conf` and `samba/smb.conf` under `/etc/netns/<name>/`. `ip netns exec` makes the files in that folder appear as `/etc` inside the space. Two tweaks were needed only in this working environment: a firewall rule Docker had put in place was blocking traffic within the bridge, so I opened it with `iptables -I DOCKER-USER -i br-lab -o br-lab -j ACCEPT`; and `samba-tool` and Samba's helper scripts have to run on the distribution's default Python (3.12), so I made sure they did.

??? note "krb5.conf for pc15 and pc23, and the scripts for the two scenes"
    ```ini
    [libdefaults]
    	default_realm = CORP.EXAMPLE
    	dns_lookup_realm = false
    	dns_lookup_kdc = true
    	dns_uri_lookup = false
    	rdns = false
    	udp_preference_limit = 1
    ```

    `dns_lookup_kdc = true` makes the client find the domain controller through DNS SRV, and `udp_preference_limit = 1` sends Kerberos over TCP from the start (tickets are big, so UDP tends to give error 52). `rdns = false` and `dns_uri_lookup = false` keep unnecessary DNS queries out of the capture.

    ```sh
    #!/bin/sh
    # An ordinary morning (hypothetical case): what jkim does on pc15 (10.10.6.15)
    export KRB5CCNAME=/tmp/krb5cc_jkim
    dig +short _ldap._tcp.dc._msdcs.corp.example SRV           # 1) find the domain controller (DNS SRV)
    net ads lookup -S dc01.corp.example > /dev/null            # 2) ask the domain controller "are you there?" (CLDAP)
    echo 'wrong-password'  | kinit jkim > /dev/null 2>&1        # 3) get the password wrong once
    sleep 2
    echo 'Practice-Only-2' | kinit jkim > /dev/null 2>&1        #    log on again (get a TGT)
    kvno cifs/dc01.corp.example > /dev/null                   #    (lab workaround, see section 5.1)
    smbclient -N //dc01.corp.example/sysvol --use-kerberos=required \
      -c 'cd corp.example/Policies/{31B2F340-016D-11D2-945F-00C04FB984F9}; get GPT.INI /dev/null' > /dev/null 2>&1   # 4) check the group policy version
    ldapsearch -N -Q -LLL -Y GSSAPI -H ldap://dc01.corp.example -b dc=corp,dc=example \
      '(sAMAccountName=jkim)' memberOf > /dev/null              # 5) look up my own account
    ```

    ```sh
    #!/bin/sh
    # Re-enacting Wednesday night (hypothetical case): what's done on pc23 (10.10.6.23) with yhan's credentials
    export KRB5CCNAME=/tmp/krb5cc_yhan
    echo 'Practice-Only-4' | kinit yhan > /dev/null 2>&1        # 1) get a TGT
    B='-N -Q -LLL -Y GSSAPI -H ldap://dc01.corp.example -b dc=corp,dc=example'
    ldapsearch $B '(objectClass=user)' sAMAccountName > /dev/null                      # 2) every user
    ldapsearch $B '(objectClass=computer)' dNSHostName > /dev/null                    #    every computer
    ldapsearch $B '(&(objectClass=user)(servicePrincipalName=*))' servicePrincipalName > /dev/null   # 3) accounts with an SPN
    kvno MSSQLSvc/db01.corp.example:1433 > /dev/null            # 4) request a ticket for that service
    rpcclient -U 'CORP\yhan%Practice-Only-4' 10.10.1.10 -c 'enumdomusers' > /dev/null   # 5) SAMR user list by IP address
    ```

    ```sh
    #!/bin/sh
    # Capture and run both scenes (for this working environment). Captures on the br-lab bridge.
    rm -f /tmp/krb5cc_jkim /tmp/krb5cc_yhan
    dumpcap -q -i br-lab -P -w domain.pcap > dumpcap.log 2>&1 & DP=$!
    sleep 2
    ip netns exec pc15 sh morning.sh
    sleep 5
    ip netns exec x23 sh evening.sh
    sleep 2; kill $DP; sleep 1
    ```

Here's what each line of the morning script means.

- `dig … SRV`: ask DNS "where is this domain's LDAP server (domain controller)?". Windows looks up the same SRV records.
- `net ads lookup`: send the domain controller it found a short CLDAP question and get back the domain and role information. It's the same kind of query Windows' "DC locator" sends.
- The two `kinit jkim` lines: first with the wrong password, then two seconds later with the right one to get a TGT. On Windows this corresponds to the moment you type your password at the logon screen.
- `kvno cifs/…`: get the file-sharing service's ticket in advance. This is **a workaround needed only in this practice environment**. When Samba 4.19's `smbclient` requests this ticket itself, the account name in the reply shows up as anonymous (`WELLKNOWN/ANONYMOUS`), so to avoid confusing readers I had the MIT tool fetch it first.
- `smbclient … get GPT.INI`: read the group policy version file. This is what a domain PC does when it checks group policy.
- `ldapsearch -Y GSSAPI …`: authenticate with Kerberos and look up your own account's group information. `-N` tells it not to turn the server name into something else via reverse DNS (the practice DNS has no reverse records).

**(Actual output)** (`net ads lookup` response, excerpt)

```text
Information for Domain Controller: 10.10.1.10

Response Type: LOGON_SAM_LOGON_RESPONSE_EX
GUID: 8a7e0a2a-297a-4ac8-8a65-e0a4d4b84555
Flags:
	Is a PDC:                                   yes
	Is a GC of the forest:                      yes
	Is an LDAP server:                          yes
	Supports DS:                                yes
	Is running a KDC:                           yes
	Is running time services:                   yes
Forest: corp.example
Domain: corp.example
Domain Controller: dc01.corp.example
Pre-Win2k Domain: CORP
Pre-Win2k Hostname: DC01
Server Site Name: Default-First-Site-Name
Client Site Name: Default-First-Site-Name
```

A single CLDAP response contains the domain name, the domain controller's name and roles (authentication server, time server, global catalogue) and the **site name**. This query and response aren't encrypted, so if an unfamiliar device sent this query you can say "this device was looking for this domain".

### 5.2 Reading Kerberos { #read-kerberos }

```bash
tshark -r domain.pcap -Y 'kerberos.msg_type == 11 || kerberos.msg_type == 13 || kerberos.msg_type == 30' \
  -T fields -E separator='|' -e frame.time_relative -e ip.dst -e kerberos.msg_type \
  -e kerberos.CNameString -e kerberos.SNameString -e kerberos.etype -e kerberos.error_code
```

- The filter: pick only AS-REP (11), TGS-REP (13) and KRB-ERROR (30). These are **the reply side**, which carries the account name in plaintext (section 4.1).
- `ip.dst`: where the reply went, in other words the PC that made the request.
- `kerberos.CNameString`, `kerberos.SNameString`: the account and service names. Multi-part names are joined with commas (`krbtgt,CORP.EXAMPLE` is `krbtgt/CORP.EXAMPLE`).
- `kerberos.etype`: collects the encryption type numbers from several places in the message (more on this in section 6.2).
- `kerberos.error_code`: the error number.

**(Actual output)** (capture started 2026-12-10 04:33:41 KST; times are seconds from the start)

```text
0.054986000|10.10.6.15|30|jkim|krbtgt,CORP.EXAMPLE|18|25
0.065652000|10.10.6.15|30|jkim|krbtgt,CORP.EXAMPLE|18|24
2.076008000|10.10.6.15|30|jkim|krbtgt,CORP.EXAMPLE|18|25
2.087844000|10.10.6.15|11|jkim|krbtgt,CORP.EXAMPLE|18,18,18|
2.096432000|10.10.6.15|13|jkim|cifs,dc01.corp.example|18,18,18|
2.136399000|10.10.6.15|30|jkim|krbtgt,CORP.EXAMPLE||13
2.166076000|10.10.6.15|13|jkim|ldap,dc01.corp.example|18,18,18|
7.186541000|10.10.6.23|30|yhan|krbtgt,CORP.EXAMPLE|18|25
7.198520000|10.10.6.23|11|yhan|krbtgt,CORP.EXAMPLE|18,18,18|
7.210546000|10.10.6.23|13|yhan|ldap,dc01.corp.example|18,18,18|
7.260782000|10.10.6.23|13|yhan|MSSQLSvc,db01.corp.example:1433|18,23,18|
```

**Result.** The first seven lines are `pc15`'s morning. The first `kinit` got error **25** (pre-authentication required, normal) followed by **24** (wrong password). The `kinit` two seconds later went through 25 again and then got an **AS-REP (11)**, in other words a TGT. After that it received service tickets (13) for file sharing (`cifs/dc01`) and the directory (`ldap/dc01`) in turn. The error **13** (`BADOPTION`) at 2.136 seconds is `smbclient` asking for one more TGT "that can be passed on to another server" (for delegation) and being refused. That's how this practice client behaves, and the refusal is correct (delegation isn't allowed for the domain controller).

**Interpretation.** Not every error line is an incident. 25 comes with almost every logon, and 13 can just be a client program's habit. What deserves attention is **how many 24s there were, for which accounts and at what intervals**. Dozens of 24s on one account is password guessing; one or two 24s spread evenly across many accounts is what an attack trying one common password against lots of accounts (password spraying) looks like. And `jkim` getting the password wrong once and succeeding shortly after can't be told apart from a person's typo, so on its own it supports no conclusion at all.

### 5.3 Through Zeek { #zeek-view }

```bash
docker run --rm -v "$PWD":/w -w /w/z zeek/zeek:9.0.1 sh -c \
  'zeek -C -r ../domain.pcap && zeek-cut id.orig_h request_type client service success error_msg cipher < kerberos.log'
```

- `-w /w/z`: write the logs into the `z` folder (an empty folder made beforehand).
- `zeek-cut …`: pull the requesting PC, request type (AS/TGS), account, service, success, error and ticket encryption type (`cipher`) out of `kerberos.log`.

**(Actual output)**

```text
10.10.6.15	AS	jkim/CORP.EXAMPLE	krbtgt/CORP.EXAMPLE	F	KDC_ERR_PREAUTH_FAILED	-
10.10.6.15	AS	jkim/CORP.EXAMPLE	krbtgt/CORP.EXAMPLE	T	-	aes256-cts-hmac-sha1-96
10.10.6.15	TGS	jkim/CORP.EXAMPLE	cifs/dc01.corp.example	T	-	aes256-cts-hmac-sha1-96
10.10.6.15	TGS	jkim/CORP.EXAMPLE	krbtgt/CORP.EXAMPLE	F	KDC_ERR_BADOPTION	-
10.10.6.15	AP	/CORP.EXAMPLE	cifs/dc01.corp.example	T	-	aes256-cts-hmac-sha1-96
10.10.6.15	TGS	jkim/CORP.EXAMPLE	ldap/dc01.corp.example	T	-	aes256-cts-hmac-sha1-96
10.10.6.23	AS	yhan/CORP.EXAMPLE	krbtgt/CORP.EXAMPLE	T	-	aes256-cts-hmac-sha1-96
10.10.6.23	TGS	yhan/CORP.EXAMPLE	ldap/dc01.corp.example	T	-	aes256-cts-hmac-sha1-96
10.10.6.23	TGS	yhan/CORP.EXAMPLE	MSSQLSvc/db01.corp.example:1433	T	-	rc4-hmac
```

**Result.** It tells the same story as tshark, tidied into one transaction per line. Two things are different. First, there **isn't a single error 25**. Zeek's Kerberos script leaves "pre-authentication required" errors out of the log by default (`KRB::ignored_errors`), because they'd make the log far too noisy. The script's comment does recommend changing this, though, if you want to catch the attack that hunts for **accounts with pre-authentication turned off** and cracks their replies offline (AS-REP roasting). Second, there's an extra `AP` line. That's Zeek separately recording the moment a service ticket was presented **inside** the SMB connection (AP-REQ); the account name at that point is in the encrypted part, so it's blank.

## 6. Example with a condition: re-enacting Wednesday night { #evening }

**Goal.** On `pc23`, using `yhan`'s credentials, "look up every account and computer, find a service account and get its ticket, and pull an account list by IP address", then see how that looks different from the morning on the network. No attack tools were used; they're all ordinary Linux admin tools. That's exactly the point.

### 6.1 LDAP: the content's hidden, the size isn't { #ldap-sealed }

```bash
docker run --rm -v "$PWD":/w -w /w/z zeek/zeek:9.0.1 sh -c \
  "zeek-cut id.orig_h id.resp_p proto service orig_bytes resp_bytes < conn.log | awk '\$2==389 || \$2==445' | sort"
```

- Pick out only the 389 (LDAP, CLDAP) and 445 (SMB) connections from `conn.log` and look at the bytes sent (`orig_bytes`) and received (`resp_bytes`).

**(Actual output)**

```text
10.10.6.15	389	tcp	-	1766	560
10.10.6.15	389	udp	ldap_udp	67	138
10.10.6.15	389	udp	ldap_udp	68	140
10.10.6.15	445	tcp	gssapi,krb,smb	3372	1941
10.10.6.23	389	tcp	-	1769	26708
10.10.6.23	389	tcp	-	1770	4046
10.10.6.23	389	tcp	-	1799	1403
10.10.6.23	445	tcp	gssapi,ntlm,smb,dce_rpc	3078	13960
```

**Result.** `pc15`'s LDAP lookup (its own account) received 560 bytes. `pc23`'s three received 26,708 bytes (347 entries for `objectClass=user`: computer accounts inherit the user class, so the 306 users came back along with the 41 computers), 4,046 bytes (the 41 computers) and 1,403 bytes (the three accounts with an SPN: `krbtgt`, `svc-report` and `DC01$`). I counted the entries by running the same queries again separately. The bytes sent are almost the same each time (about 1.7 KB), because most of it is the authentication step carrying the Kerberos ticket. In other words, **the questions are about the same size, the answers very different sizes**. The practice domain has just over 300 people, but in a real domain with thousands of users, the "every user" response runs to several MB. The six responses of 80–400 KB in lesson 3.4 looked exactly like this.

So can we see what was searched for?

```bash
docker run --rm -v "$PWD":/w -w /w/z zeek/zeek:9.0.1 sh -c \
  'zeek-cut id.orig_h opcode result argument < ldap.log; zeek-cut id.orig_h scope result_count filter < ldap_search.log; zeek-cut analyzer_kind analyzer_name id.orig_h id.resp_p < analyzer.log'
```

**(Actual output)**

```text
10.10.6.15	bind SASL	SASL bind in progress	GSSAPI
10.10.6.23	bind SASL	SASL bind in progress	GSSAPI
10.10.6.23	bind SASL	SASL bind in progress	GSSAPI
10.10.6.23	bind SASL	SASL bind in progress	GSSAPI
10.10.6.15	base	1	(&(NtVer=0x00000006)(AAC=00:00:00:00))
10.10.6.15	base	1	(&(NtVer=0x00000006)(AAC=00:00:00:00))
protocol	LDAP_TCP	10.10.6.15	389
protocol	LDAP_TCP	10.10.6.23	389
protocol	LDAP_TCP	10.10.6.23	389
protocol	LDAP_TCP	10.10.6.23	389
```

**Result.** `ldap.log` has just one line per connection, all four saying "authentication started with GSSAPI (Kerberos)". The only searches in `ldap_search.log` are `pc15`'s two **CLDAP** queries (plaintext, so the filter is visible). After authentication, the TCP LDAP was encrypted, and `analyzer.log` recorded, for each connection, that Zeek's LDAP analyser gave up trying to parse it. For the same reason, the `service` field in `conn.log` was blank too. Open it in Wireshark and this part shows only as `SASL GSS-API Privacy: payload`.

**Interpretation.** This is the reality of a Windows domain. A tool scraping the entire directory and Outlook checking its own account both look, on the network, like "an LDAP connection authenticated with Kerberos". The clues that separate them are **the size and number of responses, the timing and the source**. If you know the distribution of what that PC normally receives over LDAP, you can find time windows with a cluster of responses dozens of times larger. To know what was actually queried, you need the domain controller to have been set up to record LDAP searches (diagnostic logging, event 1644 and so on) or process records from the endpoint.

### 6.2 A service ticket issued with RC4 { #spn-ticket }

Look again at the last line of the output in section 5.2. `yhan` got a ticket for `MSSQLSvc/db01.corp.example:1433`, and the `etype` is `18,23,18`. I expanded the message to see where each of the three values sits.

```bash
tshark -r domain.pcap -Y 'kerberos.msg_type == 13 && kerberos.SNameString contains "MSSQL"' -O kerberos \
  | sed -n '/^        ticket/,/^        enc-part/p'
```

- `-O kerberos`: expand only the Kerberos part.
- `sed -n '/^        ticket/,/^        enc-part/p'`: cut out just the ticket (`ticket`) section.

**(Actual output)** (ciphertext line omitted)

```text
        ticket
            tkt-vno: 5
            realm: CORP.EXAMPLE
            sname
                name-type: kRB5-NT-PRINCIPAL (1)
                sname-string: 2 items
                    SNameString: MSSQLSvc
                    SNameString: db01.corp.example:1433
            enc-part
                etype: eTYPE-ARCFOUR-HMAC-MD5 (23)
                kvno: 2
```

**Result.** The ticket itself is encrypted with **RC4 (23)**. The other two 18s were the protective data at the front of the reply (FAST-related data this Samba domain controller adds) and the encryption type of the reply body, which only the client can decrypt. The ticket `yhan` got for `ldap/dc01` was AES256 (18), so why is only this one RC4? Because the `svc-report` account had no **supported encryption types** (`msDS-SupportedEncryptionTypes`) set. This Samba 4.19 domain controller issued tickets for such service accounts with RC4. Windows domains behaved similarly for a long time, and since 2022 that default has been moving towards AES in several stages (section 10).

**Interpretation.** RC4 tickets can be guessed against offline far faster than AES tickets, so attack tools sometimes deliberately claim to support only RC4 when requesting tickets. In an investigation, then, ask: ① does that account normally use that service (a SQL service ticket for a user who doesn't do the reporting?); ② did it get tickets for **several SPNs** in quick succession; ③ was there an LDAP search for accounts with an SPN just before (the third, 1,403-byte query in section 6.1); and ④ was the ticket RC4? This re-enactment ticks all four, but that still doesn't let you say "the password was cracked". Getting a ticket is normal Kerberos behaviour, and the guessing happens on the attacker's own machine, leaving no trace on the network. The next clue is **whether that service account later logged on from somewhere unusual**.

### 6.3 SAMR called by IP address, and NTLM { #ntlm-samr }

```bash
docker run --rm -v "$PWD":/w -w /w/z zeek/zeek:9.0.1 sh -c \
  'zeek-cut id.orig_h username hostname domainname success < ntlm.log; zeek-cut id.orig_h path share_type < smb_mapping.log; zeek-cut id.orig_h named_pipe endpoint operation < dce_rpc.log'
```

- `ntlm.log`: the user, computer name, domain and success of NTLM authentication.
- `smb_mapping.log`: the shares (`\\server\share`) connected to over SMB, and their type.
- `dce_rpc.log`: the RPC operations called through named pipes inside SMB.

**(Actual output)**

```text
10.10.6.23	yhan	PC23	CORP	T
10.10.6.15	\\\\dc01.corp.example\\IPC$	PIPE
10.10.6.15	\\\\dc01.corp.example\\sysvol	DISK
10.10.6.23	\\\\10.10.1.10\\IPC$	PIPE
10.10.6.23	\\pipe\\samr	samr	SamrConnect5
10.10.6.23	\\pipe\\samr	samr	SamrEnumerateDomainsInSamServer
10.10.6.23	\\pipe\\samr	samr	SamrLookupDomainInSamServer
10.10.6.23	\\pipe\\samr	samr	SamrOpenDomain
10.10.6.23	\\pipe\\samr	samr	SamrEnumerateUsersInDomain
10.10.6.23	\\pipe\\samr	samr	SamrCloseHandle
10.10.6.23	\\pipe\\samr	samr	SamrCloseHandle
```

**Result.** `pc15` connected to the share **by name** (`\\dc01.corp.example\sysvol`) and used Kerberos, while `pc23` connected **by IP address** (`\\10.10.1.10\IPC$`) and used **NTLM**. `ntlm.log` carried over the user `yhan`, the computer `PC23` and the domain `CORP` straight from the plaintext. Then, through `\pipe\samr` on the `IPC$` share, a sequence of RPC operations was called: "list domains → open domain → **enumerate users**". Most of the 13,960 bytes this connection received is the user list. The connection was signed but not encrypted, so even the operation names were visible. Had SMB encryption been on, `dce_rpc.log` would have been empty (lesson 3.9).

**Interpretation.** Having already pulled the user list over LDAP in section 6.1, pulling it again over SAMR is an odd thing for a person to do. It looks more like **an automated reconnaissance tool** working through several methods in turn. Connecting by IP address and ending up with NTLM points the same way. But an admin script could do this too, so you need to confirm which process on that PC made these connections at that time (the endpoint's process and network records).

## 7. Through the domain controller's events { #dc-events }

Here's how the things we saw on the network would be recorded in the Security log if this were a Windows domain controller. This practice domain is Samba, which doesn't produce Windows event logs. The mapping below applies **on a Windows domain controller with the relevant audit policies switched on**.

| Seen on the network | Event ID | What the event means and the fields to look at |
| --- | --- | --- |
| AS-REP (TGT issued) | **4768** | A Kerberos authentication ticket (TGT) was requested. Account, client address, result code (0x0 = success), encryption type |
| Error 24 (wrong password) | **4771** | Kerberos pre-authentication failed. Failure code **0x18** (= 24) is a wrong password. Count guessing attacks by account and client address |
| Error 6 (no such account) etc. | **4768** | Failed TGT requests are also recorded in 4768 with a result code (e.g. 0x6) |
| TGS-REP (service ticket) | **4769** | A Kerberos service ticket was requested. Service name and **ticket encryption type**. **0x17** (= 23, RC4) for a service that isn't normally used is a candidate for a Kerberoasting check |
| NTLM authentication (section 6.3) | **4776** | The domain controller attempted to validate an account's credentials (NTLM). Account and **requesting computer name** (Workstation) |
| Actually logging on to a server | **4624** | Successful logon (in the target server's log). Logon type **3** = network logon, authentication package (Kerberos/NTLM), remote address |
| Failed logon | **4625** | Failed logon (in the target server's log). Failure reason and remote address |
| Share access | **5140** | A network share was accessed (`\\*\SYSVOL`, `\\*\IPC$` and so on). File share auditing must be on |
| File access checks within a share | **5145** | Access check on an individual file or pipe in a share (e.g. `samr`). High volume, so it's usually only switched on for the servers that need it |

**[Caution]** These events are only recorded when the audit policies are on (in advanced audit policy, "Kerberos Authentication Service", "Kerberos Service Ticket Operations", "Credential Validation", "File Share" and so on). Also, 4768, 4769, 4771 and 4776 are recorded on **the domain controller that handled the authentication**, while 4624, 4625 and 5140 are recorded on **the server that was connected to**. If there are several domain controllers, first find which one handled the authentication for the incident. The network-side Kerberos records (section 5.3) point the way. For collecting and moving event logs, see [lesson 2.11](../part-2/windows-event-logs.md).

## 8. Exchange and Outlook { #exchange-outlook }

### 8.1 Many counters, one front door { #access-paths }

**Analogy: the counters at a post office.** Collecting mail, sending parcels and changing your address each have their own counter, but every customer walks in through **the same front door**. Watching the front door from outside, you can't tell who went to which counter. Exchange is the same. There are several ways in, but these days nearly all of them use the same door: **HTTPS on port 443**.

**Where the analogy breaks down.** A post office doorman at least sees what customers look like. With HTTPS wrapped in TLS, all you can see from outside is the address connected to, the server name (SNI), and how much went back and forth and when. The URL path inside (which counter) isn't visible.

| Way in | Who uses it | Server-side URL path | Notes |
| --- | --- | --- | --- |
| MAPI over HTTP | Outlook for Windows (classic) | `/mapi/emsmdb/`, `/mapi/nspi/` | Today's default. Arrived in 2014 |
| Outlook Anywhere (RPC over HTTP) | Older Outlook | `/rpc/rpcproxy.dll` | On its way out (section 10) |
| Outlook on the web (OWA) | Browsers | `/owa/` | Webmail |
| Exchange Web Services (EWS) | Some Outlook for Mac, integrations, scripts | `/EWS/Exchange.asmx` | The route for reading a mailbox programmatically |
| Exchange ActiveSync (EAS) | Mobile mail apps | `/Microsoft-Server-ActiveSync` | Device ID is recorded |
| Autodiscover | Every client | `/autodiscover/autodiscover.xml` and others | Initial set-up and periodic checks |

In the past, internal Outlook clients connected to Exchange **directly** over RPC (TCP 135 and dynamic ports). Back then you could even pull some mail content out of internal packets, because the data inside the RPC messages was only masked by a simple **XOR with 0xA5**. Microsoft's own specification says this isn't a security feature, just enough to stop it being easily readable. XOR with the same value a second time gets you back to the original.

```bash
python3 -c "
b = 'Subject: Q4 supplier list'.encode()
x = bytes(c ^ 0xA5 for c in b)
print(x.hex(' '))
print(bytes(c ^ 0xA5 for c in x).decode())
"
```

**(Actual output)**

```text
f6 d0 c7 cf c0 c6 d1 9f 85 f4 91 85 d6 d0 d5 d5 c9 cc c0 d7 85 c9 cc d6 d1
Subject: Q4 supplier list
```

Today this data sits inside HTTPS, so unless you're somewhere that can decrypt TLS (a TLS-inspecting proxy, or the server itself), you'll never get as far as the XOR. The request body in MAPI over HTTP carries a buffer in the same format, so just bear in mind that even after decrypting TLS you may run into parts masked this way.

### 8.2 What you see depends on where you look { #where-you-look }

Capture on the internal LAN and you'll see HTTPS between Outlook and Exchange, a lot of LDAP and Kerberos between the Exchange servers and the domain controllers (Exchange queries AD a great deal), and connections between Exchange servers. Capture at the internet edge or in the DMZ and you'll see SMTP (port 25) with outside mail servers, plus HTTPS coming in from OWA, ActiveSync and Outlook outside. In a company on Microsoft 365, clients' mail traffic goes straight out to Microsoft without touching the company's servers at all.

A quick word on the mail protocols themselves. Servers talk to each other over SMTP on 25; clients send mail on 587 (starting encryption with STARTTLS) or 465 (TLS from the start), and receive over IMAP 143/993 or POP3 110/995. STARTTLS is often configured to **carry on without encryption** if the other side doesn't support it, so at the edge you can come across plaintext mail and plaintext authentication (`AUTH LOGIN` and `AUTH PLAIN` are just Base64). And mail clients' "Secure Password Authentication (SPA)" uses **NTLM** inside SMTP, IMAP or POP, so on an unencrypted connection the NTLM messages from section 4.2 (user, domain and computer names) are visible inside the mail protocol.

**Where do VPN users show up?** Staff working from home or travelling come in over the VPN and use the domain controllers, file servers and Exchange. At the internet boundary this traffic shows up only as **one encrypted tunnel to the VPN appliance** (lesson 3.2, section 6.1); you see the individual Kerberos, LDAP, SMB and HTTPS connections only **inside the VPN appliance**, where the tunnel ends. And the source then isn't the user's home address but an address from the **internal pool** the VPN appliance hands out. So when an address from the VPN pool shows up in the Kerberos records from section 4.1 or the events in section 7, you need the VPN appliance's connection logs (who came in, when, from which outside address, and which internal address they were given) to link **the person and the outside address**. Leave the inside of the VPN appliance out when you design collection points, and remote users' domain activity won't be recorded anywhere.

**[Caution] Outlook can look like a beacon.** Outlook and mobile mail apps keep repeating long-held requests to the server so they hear about new mail. In flows, that shows up as **connections to the same server at regular intervals** all day. If you run beacon detection ([Beaconing & C2 Detection](../../../network/beaconing-c2.md)), it's normal for Exchange or Microsoft 365 to come out near the top, so classify regular connections to known mail servers separately.

### 8.3 Telling the counters apart with server logs { #exchange-logs }

On the network it's all 443, but inside the Exchange server there are per-counter records. First, the **IIS logs** (W3C format) record the URL path, user name, client address, User-Agent and status code for every request. Second, under `Logging\HttpProxy\` in the Exchange installation folder, there are **per-protocol folders** (Mapi, OWA, EWS, EAS, RpcHttp, Autodiscover and so on) recording where the front end passed each request. Third, the record of mail going back and forth is in the **message tracking logs**.

**(Illustrative output)** (IIS log, fields: `date time s-ip cs-method cs-uri-stem s-port cs-username c-ip cs(User-Agent) sc-status time-taken`)

```text
2026-11-11 12:31:07 10.10.1.30 POST /mapi/emsmdb/ 443 CORP\jkim 10.10.6.15 Microsoft+Office/16.0+(Windows+NT+10.0;+Microsoft+Outlook+16.0) 200 31
2026-11-11 12:31:44 10.10.1.30 POST /Microsoft-Server-ActiveSync/default.eas 443 jkim@corp.example 198.51.100.24 Outlook-iOS-Android/1.0 200 1205
2026-11-11 12:47:52 10.10.1.30 POST /EWS/Exchange.asmx 443 CORP\yhan 10.10.6.23 python-requests/2.32 200 2214
```

The first line is Outlook on an internal PC (MAPI over HTTP), and the second a mobile app coming in from outside (ActiveSync). The third is a record of EWS being called from a user PC with **a script's User-Agent**. EWS is a handy route for reading a mailbox programmatically, so when a User-Agent that isn't a human-facing client, an account that doesn't normally use it, and lots of requests in a short time all coincide, it may be someone siphoning off mailbox content. Of course, User-Agents can be set to anything, so read it alongside the timing, the source and other records from the same time.

## 9. Interpreting it in a real investigation { #in-practice }

Set out the way an incident report would, the re-enactment in section 6 comes to this.

**① Observed facts.** At about 04:33:48 (KST) on 2026-12-10, `10.10.6.23` got a TGT as the account `yhan` and, within less than a second, opened three LDAP connections to the domain controller (responses of 26,708, 4,046 and 1,403 bytes). It then got a service ticket for `MSSQLSvc/db01.corp.example:1433`, and that ticket was encrypted with RC4. Straight afterwards it connected to `\\10.10.1.10\IPC$` with NTLM and enumerated the domain's users over SAMR (13,960-byte response).

**② Hypotheses.** Someone holding `yhan`'s credentials (or a program running on `pc23`) may have surveyed the domain's accounts, computers and service accounts, then fetched the ticket for one service account in preparation for offline guessing. The speed and ordering would be hard to manage by hand, so it's likely an automated tool.

**③ Conclusions that need more evidence.** Before you can write "the service account was compromised", you need to check whether `svc-report` **later** logged on from an unusual computer (4624, 4768) and what happened with that account's privileges. Before you can write "yhan's account was misused", check who was using `pc23` at that time (logon records) and which process made the connections (endpoint records). Then widen the scope by searching the domain controller's 4769 records for whether the same account also received RC4 tickets for **other SPNs**. As an immediate response, you could recommend changing `svc-report`'s password to something long and random and setting it to use AES only.

Here's the order of checks for domain traffic.

1. First filter out the normal repetition (group policy's `GPT.INI`, time sync, the fixed sequence right after logon).
2. Count Kerberos errors 24, 6 and 18 by account and by source to find guessing.
3. Build a list of **service names** in TGS requests by source, and flag services not normally used and RC4 tickets.
4. Gather connections that used NTLM separately, and work out why they weren't Kerberos (connection by IP address, local accounts and so on).
5. For LDAP, look at the size and number of responses rather than content; for RPC, the operation names (if visible). Escalate replication requests from anything that isn't a domain controller straight away.
6. Use the timings and accounts seen on the network to find the matching events on the domain controllers and target servers (4768, 4769, 4771, 4776, 4624, 5140) and check them against each other.
7. **Don't forget internal websites.** Document-sharing sites such as SharePoint, internal wikis and business systems often log in with domain accounts. If such a site is served over plain HTTP or uses Basic authentication (which is only Base64), accounts and passwords cross the network as they are; if it uses NTLM, the NTLM messages from section 4.2 travel inside an HTTP header (`Authorization: NTLM …`) and become material for offline guessing. Attackers also search internal documents for words like "password" or "login details" to harvest credentials written in them. So check the requests the suspect source sent to internal web servers (proxy logs in Part 1, HTTP analysis and web server logs in Part 2) for **search terms and downloaded documents**.

## 10. 2026 supplement { #updates-2026 }

- **[Changed] RC4 being retired from Kerberos** (checked: 2026-12-09). Windows updates released on or after 8 November 2022 (the response to CVE-2022-37966) moved the default for accounts with no encryption type set from RC4 towards AES. Domain controllers running Windows Server 2025 don't issue RC4 TGTs. Microsoft's documentation goes further, setting out a plan to remove RC4 from the encryption types domain controllers "assume are supported by default" by the end of the second quarter of 2026, along with preparation guidance (KB5073381, CVE-2026-20833). So in domains with old service accounts still around, RC4 tickets like the one in section 6.2 can still turn up, while in a tidied-up domain **an RC4 ticket is itself an anomaly**. [Detect and remediate RC4 usage in Kerberos](https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos).
- **[Changed] NTLMv1 removed and NTLM being phased out** (checked: 2026-12-09). NTLMv1 has been removed from Windows 11 24H2 and Windows Server 2025. Blocking of single sign-on using credentials derived from NTLMv1 arrived in audit mode from August 2025, and from the 13 October 2026 security update, **Enforce** became the default when the registry value is absent (where Credential Guard is off; events 4024 and 4025 are in `Microsoft-Windows-NTLM/Operational`). For NTLM as a whole, a post on 29 January 2026 set out three phases: ① enhanced NTLM auditing, available now; ② replacement features in the second half of 2026 (IAKerb, Local KDC); and ③ network NTLM disabled by default in the next major Windows Server release. The rarer NTLM becomes, the more **the NTLM records in section 4.2 stand out as clues**. [KB5066470](https://support.microsoft.com/help/5066470), [Advancing Windows security: disabling NTLM by default](https://techcommunity.microsoft.com/blog/Windows-ITPro-blog/advancing-windows-security-disabling-ntlm-by-default/4489526).
- **[Changed] Outlook Anywhere (RPC over HTTP) on its way out** (checked: 2026-12-09). Exchange Online has not supported RPC over HTTP since 31 October 2017 and uses MAPI over HTTP. On-premises, support for Exchange 2016 and 2019 ended in October 2025, and organisations are moving to Exchange Server Subscription Edition (SE), released on 1 July 2025. Microsoft flagged that Outlook Anywhere would be removed from SE's first cumulative update (CU1), but as of 2026-12-09 the build list has no CU1 yet, only security updates for RTM (the latest on 8 December 2026). So you can still come across `/rpc/rpcproxy.dll` in the IIS logs of on-premises servers. [RPC over HTTP end of support in Microsoft 365](https://learn.microsoft.com/en-us/troubleshoot/exchange/administration/rpc-over-http-end-of-support), [Exchange Server build numbers and release dates](https://learn.microsoft.com/en-us/exchange/new-features/build-numbers-and-release-dates), [Exchange Server 2019 lifecycle](https://learn.microsoft.com/en-us/lifecycle/products/exchange-server-2019), [Exchange Server Roadmap Update](https://techcommunity.microsoft.com/blog/exchange/exchange-server-roadmap-update/4132742).
- **[Changed] The new Outlook doesn't connect to on-premises Exchange** (checked: 2026-12-09). The new Outlook for Windows doesn't support on-premises Exchange accounts; only Exchange Online (Microsoft 365) accounts work. If you see the new Outlook in a company running in-house Exchange, that PC's mail traffic is probably going to Microsoft 365 rather than the internal server. [Accounts in the new Outlook for Windows](https://learn.microsoft.com/deployoffice/outlook/get-started/supported-account-types).
- **[Supplement] Zeek's LDAP analyser** (checked: 2026-12-10, tested). Zeek 9.0.1 has an LDAP analyser that writes `ldap.log` and `ldap_search.log`, but as in section 6.1 it couldn't parse LDAP once SASL encryption kicked in, and recorded the failure in `analyzer.log`. Think of it as keeping content only for plaintext LDAP and CLDAP (finding domain controllers).

## 11. Summary { #summary }

- A domain PC finds the domain controller with DNS SRV, checks it with CLDAP, authenticates with Kerberos, then uses SMB (group policy) and LDAP (the directory). That repetition is what normal looks like.
- What Kerberos leaves in plaintext is the account name, service name, error codes and encryption type. Error 25 is usually normal, 24 is a wrong password and 6 is an account that doesn't exist.
- A service ticket with encryption type 23 (RC4) is a clue that should make you think of Kerberoasting. But getting a ticket is normal behaviour in itself, so confirm it from what that service account does afterwards.
- NTLM is used for connections by IP address, local accounts and so on, and leaves user, domain and computer names in plaintext. The response value can be used for offline guessing, so handle the pcap with care.
- Domain LDAP is usually encrypted, so judge it by **the size and number of responses** rather than content. CLDAP is plaintext.
- Confirm what you see on the network against 4768, 4769, 4771 and 4776 on the domain controller and 4624 and 5140 on the target server. They're only recorded if the audit policies are on.
- Exchange's various ways in all look like HTTPS on 443 on the network. Tell which counter was used from the URL paths in the IIS logs and HttpProxy logs.

## Review questions { #review }

**Question 1. (Error codes)** In the Kerberos records going to the domain controller, one PC sent one AS request each for 120 different accounts over five minutes. The replies were 117 error 24s and three AS-REPs. What's most likely going on, and what would you check next?

??? success "Answer and explanation"
    It's what **password spraying** looks like: trying one (common) password against lots of accounts. Trying each account only once avoids account lockouts. The **three successful accounts** matter most. Check straight away where they logged on afterwards (4624, the source in 4768/4769) and what they did, and have their passwords changed. Also check what on the source PC generated these requests. For reference, on a Windows domain controller those 117 would be recorded as 4771 (failure code 0x18).

**Question 2. (Is 25 normal?)** A colleague shows you a list of Kerberos errors and asks, "Every single logon has a PREAUTH_REQUIRED error. Is the domain controller broken?" How would you explain it? And why isn't that error in Zeek's `kerberos.log`?

??? success "Answer and explanation"
    It's the normal sequence. Many clients send their first AS request without pre-authentication; the domain controller replies "come back with pre-authentication" (error 25), and the client then sends it again with pre-authentication derived from the password. In section 5.2, a 25 came first for every logon too. Zeek leaves this error out of the log in its default settings (`KRB::ignored_errors`) because it's so common. The script's comment does recommend changing the setting to log it, though, if you want to see the attack that hunts for accounts with pre-authentication turned off (AS-REP roasting).

**Question 3. (RC4 tickets)** Gathering 4769 events, you find one user account received tickets for 14 different service names over two minutes at 11 pm, and 11 of them have a ticket encryption type of 0x17. What can you conclude, and what can't you conclude yet?

??? success "Answer and explanation"
    Collecting RC4 tickets for several SPNs in a short time is the classic shape of **a Kerberoasting attempt**. It's stronger still if that account doesn't normally use those services and there was an LDAP search for accounts with an SPN just before (visible only by its size). But you can't tell **whether any password was actually cracked**. The guessing happens offline on the attacker's machine and leaves no trace. So recommend watching later logons by those 11 service accounts (all 14 if possible), alongside changing their passwords to something long and random and setting them to use AES only.

**Question 4. (NTLM appears)** A user PC that normally shows only Kerberos one night connected to port 445 on ten servers **by IP address** and authenticated with NTLM. The hostname field in `ntlm.log` doesn't have the PC's name, but an unfamiliar one like `WIN-7Q3K…`. What might be going on?

??? success "Answer and explanation"
    Connecting by IP address means there's no service name to pick a Kerberos ticket with, so it drops down to NTLM (section 4.2). That's closer to **a tool working through a list of addresses** than a person opening shares by name in Explorer. And the computer name in an NTLM message is **a value the client fills in itself**, so an unfamiliar name could mean another tool on that PC filled it in with its own default, or that it's a different device using the same address (a virtual machine, for instance). Check the source address's MAC address and DHCP records, that PC's process records, and the target servers' 4624 events (logon type 3, authentication package NTLM).

**Question 5. (LDAP sizes)** In the flows from lesson 3.4, `10.10.6.23` connected to port 389 on the domain controller six times at 21:05 and received 80–400 KB. There are no packets. Separate what you can and can't say from this alone.

??? success "Answer and explanation"
    What you can say: outside working hours, a user PC received responses from the domain controller **far bigger** than normal (checking its own account would be hundreds of bytes to a few KB), several times in a short period. You can go as far as saying it very likely queried the directory broadly. What you can't say: what it queried (users? groups? SPNs?), which account did it, or which program. Even with packets, as in section 6.1, the content would have been encrypted. Fill in the account from Kerberos records at the same time (TGS-REPs for `ldap/…`) or the domain controller's 4769 events, and the program from endpoint records.

**Question 6. (Exchange counters)** A capture at the edge shows the external address `203.0.113.77` connecting to port 443 on the company mail server hundreds of times overnight. A colleague says, "That's an OWA brute-force attack." Can you say that from the packets alone? What do you need to check?

??? success "Answer and explanation"
    You can't. It's HTTPS, so the packets only show addresses, the server name, timing and volume; you can't tell OWA from ActiveSync, EWS or Autodiscover. A mobile mail app's normal repeated connections look like this too. Find that address's requests in the mail server's **IIS logs** and **HttpProxy logs** and look at the URL paths (`/owa/auth.owa`, `/Microsoft-Server-ActiveSync`, `/EWS/Exchange.asmx` and so on), user names, status codes (are failures repeating?) and User-Agent. If failed logins are spread across many accounts, then you can call it a guessing attack.

## References { #references }

- Tools used in the working environment: Samba 4.19.5 (Ubuntu 24.04 packages: the AD domain controller and `smbclient`, `rpcclient` and `net`), MIT Kerberos 1.20.1, OpenLDAP `ldapsearch` 2.6.10, dumpcap and tshark 4.2.2, Zeek 9.0.1 (the official Docker image). Output was produced in the early hours of 2026-12-10 (KST).
- RFC 4120, [The Kerberos Network Authentication Service (V5)](https://www.rfc-editor.org/rfc/rfc4120) (message types, error codes). Checked: 2026-12-09.
- Microsoft, [Detect and remediate RC4 usage in Kerberos](https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos) (encryption type fields in 4768 and 4769, the RC4 plan). Checked: 2026-12-09.
- Microsoft, [KB5066470: NTLMv1 changes](https://support.microsoft.com/help/5066470), [Advancing Windows security: disabling NTLM by default](https://techcommunity.microsoft.com/blog/Windows-ITPro-blog/advancing-windows-security-disabling-ntlm-by-default/4489526). Checked: 2026-12-09.
- Microsoft, [MS-OXCRPC 3.1.4.1.1.3 Obfuscation Algorithm](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxcrpc/1395a1f7-9ffe-41a0-8649-e99dc310b27b) (0xA5 XOR), [MS-OXCMAPIHTTP Execute request body](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxcmapihttp/445b11cb-71e5-4933-989c-2bb47f9dae19). Checked: 2026-12-09.
- Microsoft, [RPC over HTTP end of support in Microsoft 365](https://learn.microsoft.com/en-us/troubleshoot/exchange/administration/rpc-over-http-end-of-support), [Exchange Server build numbers and release dates](https://learn.microsoft.com/en-us/exchange/new-features/build-numbers-and-release-dates), [Exchange Server 2019 lifecycle](https://learn.microsoft.com/en-us/lifecycle/products/exchange-server-2019), [Exchange Server Roadmap Update](https://techcommunity.microsoft.com/blog/exchange/exchange-server-roadmap-update/4132742). Checked: 2026-12-09.
- Microsoft, [Exchange Server Client Connectivity Diagnostic](https://learn.microsoft.com/en-us/previous-versions/troubleshoot/exchange/exchangeserver/exchange-server-client-connectivity-diagnostic) (per-protocol folders under `Logging\HttpProxy\`), [Accounts in the new Outlook for Windows](https://learn.microsoft.com/deployoffice/outlook/get-started/supported-account-types). Checked: 2026-12-09.
- On this site: [Zeek](../../../network/zeek/index.md), [Wireshark and tshark](../../../network/wireshark-tshark.md), [Beaconing & C2 Detection](../../../network/beaconing-c2.md). In this series: [lesson 2.8, Zeek](../part-2/zeek.md), [lesson 2.11, Windows event logs](../part-2/windows-event-logs.md), [lesson 3.4](lab-visual-flow-analysis.md), [lesson 3.5](lab-lateral-movement.md).

!!! note "About this page"
    A personal study note, rewritten in my own words from several learning resources. The practice domain, scripts and captures are my own, created and run by me, and the scenario, addresses and accounts are hypothetical.
