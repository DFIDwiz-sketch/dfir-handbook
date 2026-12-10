---
title: "3.9 — SMB: versions, commands and the flow of a session"
tags:
  - training
  - network-forensics
  - smb
  - windows
---

# 3.9 — SMB: versions, commands and the flow of a session { #smb }

!!! abstract "Scope of this lesson"
    - What SMB is, and why it turns up everywhere on a Windows network
    - SMB versions (dialects) from SMB1 to SMB 3.1.1, the ports (445, 139), and what the negotiate step settles: version, signing and encryption
    - The layers of a session: connection → session (SessionId, account) → tree (TreeId, share) → open file (FileId)
    - The 19 SMB2/3 commands, and the two things an investigator must know: **CREATE handles opening, creating and even scheduling a delete**, and renaming is done with SET_INFO
    - Reading one ordinary session on a practice file server from start to finish with tshark and Zeek (run for real)
    - Conditioned examples: a share that requires encryption, and an attempt to connect with SMB1 (run for real)
    - Everyday noise, the patterns worth a closer look, and the server-side events (5140, 5145, 4624, 7045)
    - [Changed] Signing required by default, guest access blocked, SMB over QUIC, and the exit of SMBv1

!!! note "Lab environment and notation"
    **(Actual output)** was produced in this working environment (Ubuntu 24.04) in the early hours of 2026-12-10 (KST). I added a file server, `fs01` (`10.10.1.20`), to the practice network built in [lesson 3.8](windows-domain-exchange.md) (Linux network namespaces joined by a single bridge). The file server runs Samba 4.19.5's `smbd` as a **standalone server that is not joined to the domain**, and the user PC `pc15` (`10.10.6.15`) connects with Samba 4.19.5's `smbclient`. Capture used dumpcap 4.2.2; analysis used tshark 4.2.2 and Zeek 9.0.1 (official Docker image). The shares, files, accounts and passwords are all made up for practice **(Hypothetical)**. The tools print times in UTC. The first packet of the capture is at 2026-12-09 19:49:32 UTC, which is 04:49:32 on 2026-12-10 in Korean time. Because the server is Samba rather than Windows, I point out the differences as they come up.

## 1. The situation: 515 MB into an admin PC's port 445 { #situation }

**(Hypothetical)** Let's go back to the early hours of Thursday from [lesson 3.5](lab-lateral-movement.md). Here is what the flows showed. At 02:11, the admin PC `10.10.5.12` made a short connection to port 445 on four servers in turn (`.10`, `.20`, `.40`, `.50`). From 02:40, over 11 minutes, the database server `10.10.1.50` opened five connections to the admin PC's port 445 and **sent** about 515 MB. At 03:20, the user PC `10.10.6.23` connected to the same admin PC's port 445 and **took away** a similar amount.

That's as far as the flows go: who talked to whom, when, and how much. To write the report, though, we need answers to the next questions. Which **share** on the admin PC did the database server write to? An admin share such as `C$`, or one someone had just created? Which **account** did it connect with? Were the five connections **five files**? What were the file names? And was what the user PC took away **the same** data?

The answers sit inside the SMB packets. In this lesson we learn to read one SMB session from start to finish. The company's packets weren't kept, so we'll build a practice file server, capture an ordinary working session ourselves and read it. In the next lesson (3.10) we use the same method to recover files from a session.

## 2. Why does this matter? { #why }

SMB (Server Message Block) is Windows' **file-sharing protocol**. Opening `\\server\share` in File Explorer, printing, a domain PC fetching group policy (`SYSVOL` from lesson 3.8), a remote admin tool running a command on another machine: all of it rides on SMB. It's one of the most common protocols on any internal network.

That makes SMB the easiest road for attackers too. With a single account and no extra tools, they can read files on other machines, upload their own tools, and create and start services. Lateral movement, data collection and ransomware encryption often go through SMB. So an investigator needs to be able to read, from an SMB session, **who (account), where (share), what (file) and how (read, write, rename, delete)**.

SMB isn't built like HTTP, though, with "one request line, one file name". It has layers that point to each other by number (ID), the same command is used for several purposes, and signing and encryption change with the version. If you don't know that structure, you can look straight at the packets and miss "the file was deleted", or mistake the same number in a different session for the same file. This lesson walks through that structure step by step.

## 3. SMB versions and ports { #dialects }

### 3.1 From SMB1 to SMB 3.1.1 { #dialect-history }

SMB versions are called **dialects**. At the start of a connection, the client and server swap "these are the dialects I speak" and pick the highest one both know. Here are the changes worth knowing for each version.

| Version (dialect) | First Windows to use it | What an investigator should know |
| --- | --- | --- |
| SMB1 (CIFS, `NT LM 0.12`) | From the Windows NT era | Many complex commands. Signing optional, no encryption. The large worms of 2017 used an SMB1 vulnerability (MS17-010) |
| 2.0.2 | Windows Vista SP1, Server 2008 | Cut the command set to 19. Added **compounding** (several requests in one packet). Signing is HMAC-SHA256 |
| 2.1 | Windows 7, Server 2008 R2 | **Leases** (caching rights), larger transfer units |
| 3.0 | Windows 8, Server 2012 | **Encryption** arrives for the first time (AES-128-CCM). Signing becomes AES-CMAC. Multichannel (several connections used together) |
| 3.0.2 | Windows 8.1, Server 2012 R2 | Minor improvements. SMB1 can now be removed as a feature |
| 3.1.1 | Windows 10, Server 2016 | **Pre-authentication integrity** (SHA-512) checks that the negotiation wasn't tampered with in transit. Cipher AES-128-GCM. From Windows 11 and Server 2022, AES-256 and AES-GMAC signing |

Two things to take from the table. First, **encryption only exists from 3.0**. Anything sent with an earlier version is fully visible. Second, the version appears in the negotiate packets in hex: `0x0202` is 2.0.2, `0x0210` is 2.1, `0x0300` is 3.0, `0x0302` is 3.0.2 and `0x0311` is 3.1.1. If you see a connection on a company network in 2026 that negotiates `0x0202` or SMB1, it's either a very old device (a multifunction printer, a scanner, an old NAS, industrial kit) or someone deliberately chose a low version, so the device is worth checking first.

### 3.2 Ports: 445 and 139 { #ports }

SMB travels two ways. One is straight over **TCP 445** (direct hosting), the default since Windows 2000. The other is over the old **NetBIOS**, which uses UDP 137 for name lookups, UDP 138 for datagrams and TCP 139 for sessions. These days nearly everything uses 445, but on networks where NetBIOS hasn't been turned off you'll keep seeing broadcasts on 137 and 138, and old devices still connect on 139. And in 2026 there's a third way: **SMB over QUIC** uses UDP 443 (section 9).

**[Caution] Don't call it SMB just because of the port.** Attackers can use 445 to hide a tunnel or another service, and SMB can also run on other ports (the alternative ports in section 9). Zeek recognises protocols by content rather than port, so get into the habit of checking whether `smb` appears in the `service` column of `conn.log`.

### 3.3 What the negotiation settles { #negotiation }

The NEGOTIATE request and response at the start of a connection settle three things.

- **Version.** The client sends the list of versions it knows, and the server picks one.
- **Signing.** A signature made with the session key is attached to each message so nobody in the middle can alter the content. Server and client each announce whether signing is "enabled" and whether it's "required". **Signing doesn't hide anything.** In signed SMB, file names and data are still in plain view.
- **Encryption.** Available from 3.0, and in 3.1.1 the cipher is also chosen here. Whether encryption is actually switched on depends on server settings (server-wide or per share) or on the client requiring it, so a cipher being agreed doesn't mean the traffic will be encrypted.

**What it means for an investigation.** One negotiate response pair tells you **what you'll be able to see** on that connection. Below 3.0 there's no encryption, so everything is visible. On 3.x with encryption on, you see up to the session setup and then it's an opaque blob (section 6.1). Make that call first, before diving into detail, and you'll waste less effort.

### 3.4 When the negotiation happens twice, and the times in the response { #negotiate-upgrade }

Open a capture and you'll often find connections where the negotiation goes back and forth **twice**. A client that can still speak SMB1 starts with a single **SMB1-format negotiate request** listing names such as `NT LM 0.12`, `SMB 2.002` and `SMB 2.???` together. A server that knows SMB2 answers with an SMB2 negotiate response whose dialect field is `0x02FF`. `0x02FF` isn't a real version. It's a **wildcard** meaning "let's negotiate again in SMB2 or later". The client then sends an SMB2-format NEGOTIATE, and the **second response** carries the version that will actually be used. So if you see `0x02FF` in the first response and write down "connected with 2.x", you've got it wrong. On the other hand, if the server answers the first request with an SMB1 response (`NT LM 0.12`), the connection really is SMB1. Modern Windows clients with SMB1 removed send an SMB2 NEGOTIATE straight away, so this step doesn't appear.

The version agreed is **the highest one both sides know**, so the older side decides the outcome. A Windows 7 client talking to Server 2016 ends up on 2.1, and Windows 10 talking to Server 2012 R2 ends up on 3.0.2. Turn that around and the **dialect list** in the negotiate request becomes a clue to what the client is. Each generation of Windows sends a set list, so if the list's make-up or order doesn't match Windows, it may be a **non-Windows implementation** such as Samba, the Linux kernel SMB client, a NAS, a multifunction printer or an attack tool. Read it alongside the workstation name field and the OS version field (if present) in the NTLM authentication messages and your call gets firmer.

The negotiate **response** also carries two timestamps. **SystemTime** is **the server's clock** at the moment it sent the response, and **ServerStartTime** is when the server's SMB service started (both in Windows FILETIME format). Wireshark shows them as `Current Time` (`smb2.current_time`) and `Boot Time` (`smb2.boot_time`). The gap between SystemTime and the capture time tells you how far off the server's clock is, which gives you a correction when you line that server's event log times up with the network timeline. ServerStartTime can hint at when the server last rebooted, but many implementations (including modern Windows and Samba) send `0` in this field, so only use it when there's a value.

## 4. The layers of a session: connection, session, tree, file { #session-flow }

**Analogy: a library.** You walk into the library building (TCP connection) and first agree at the front desk which language you'll speak (NEGOTIATE). You show your membership card and get a **visitor pass number** (SESSION_SETUP, SessionId). With that pass you enter a particular **reading room** and get a reading-room ticket (TREE_CONNECT, TreeId). When you take a book off the shelf, it gets a **loan number** (CREATE, FileId). From then on you speak only in numbers, like "I'll read loan number 7 from page 30" (READ, WRITE). When you're done you return the book (CLOSE), leave the reading room (TREE_DISCONNECT) and hand back your pass (LOGOFF).

**Where the analogy breaks down.** First, these numbers only mean something **within that connection and session**. TreeId `0x1` in another session can be a completely different share, and once a file is closed its FileId can be reused. So files have to be tracked by **the name in the CREATE request**, not by number. Second, unlike a library, "taking a book off the shelf" (CREATE) also covers opening, creating, overwriting and even **scheduling a delete for when the file is closed** (section 4.2). Third, a single pass can get you into several reading rooms at once, a single connection can carry several sessions, and several requests can be bundled into one packet.

**Figure 1. The layers of an SMB session (based on this lesson's practice session)**

```mermaid
flowchart LR
    C["TCP connection<br/>10.10.6.15 → 10.10.1.20:445"] --> S["Session<br/>SessionId 0x15970c36<br/>account jkim (CORP)"]
    S --> T1["Tree<br/>TreeId 0x403d1d82<br/>IPC$"]
    S --> T2["Tree<br/>TreeId 0x4c7e8da3<br/>projects"]
    T2 --> F1["Open file<br/>FileId 11f13ff8-…<br/>design-v3.bin"]
    T2 --> F2["Open file<br/>FileId 64da9944-…<br/>meeting-notes.txt"]
```

**What to look for:** the account is attached to the **session**, the share name to the **tree**, and the file name to the **open file** (CREATE). So a READ or WRITE packet on its own won't tell you who read which file on which share. You have to climb back up and link FileId → TreeId → SessionId. If the capture started mid-session, the top of that chain is missing and you may not find the names at all.

### 4.1 SMB2/3 commands { #commands }

SMB2 and SMB3 have only 19 commands. They're written as numbers in the packet's `Command` field (tshark field `smb2.cmd`).

| Number | Command | What it does | What to look at in an investigation |
| --- | --- | --- | --- |
| 0 | NEGOTIATE | Agree on version, signing and cipher | Version and security level (section 3.3) |
| 1 | SESSION_SETUP | Authentication (Kerberos or NTLM) | Account, domain and computer name (plain text with NTLM) |
| 2 | LOGOFF | End the session | End of the session |
| 3 | TREE_CONNECT | Enter a share | **Share path** (`\\server\share`), `C$`, `ADMIN$`, `IPC$` |
| 4 | TREE_DISCONNECT | Leave a share | End of share use |
| 5 | CREATE | Open, create or schedule deletion of a file, folder or pipe | **File name**, result (opened or created?), times and size |
| 6 | CLOSE | Close | The moment a scheduled delete actually happens |
| 7 | FLUSH | Flush buffers | Rarely important |
| 8 | READ | Read | Length and position (offset) read |
| 9 | WRITE | Write | Length and position written, plus **RPC requests sent to a pipe** |
| 10 | LOCK | Byte-range lock | Rarely important |
| 11 | IOCTL | Device control (DFS checks, pipe transactions, server-side copy and so on) | RPC over pipes, server-side copy |
| 12 | CANCEL | Cancel a request | Rarely important |
| 13 | ECHO | Keep-alive check | Sign of a long-lived session |
| 14 | QUERY_DIRECTORY | List a folder | What was browsed (search pattern) |
| 15 | CHANGE_NOTIFY | Wait for folder change notifications | Trace of an Explorer window left open |
| 16 | QUERY_INFO | Ask for information (size, times, permissions) | File information and security settings lookups |
| 17 | SET_INFO | Change information | **Rename**, resize, change times, mark for deletion |
| 18 | OPLOCK_BREAK | Take back a caching right | The moment someone else opened the same file |

Notice there's **no DELETE and no RENAME** in this table. Commands that existed separately in SMB1 became options of CREATE and SET_INFO in SMB2. So searching by command name for "the command that deleted the file" turns up nothing.

### 4.2 What CREATE does { #create }

A CREATE request carries a file name plus several fields. These are the ones an investigator reads.

- **Disposition.** What to do depending on whether the file exists. `1` (Open) opens it if it exists and fails if not, `2` (Create) creates it only if it doesn't exist, `3` (Open If) opens it if it exists and creates it if not, and `5` (Overwrite If) overwrites it if it exists and creates it if not.
- **Desired Access.** The requested rights as bits, such as read, write and delete (`DELETE`, `0x00010000`).
- **Create Options.** If `Delete On Close` (`0x00001000`) is set, it means **delete this when it's closed**. File Explorer and many tools delete files this way. The other way is to set a "delete pending" flag (FileDispositionInformation) with SET_INFO and then close.

The CREATE **response** carries the result and information about the file.

- **Create Action.** `1` means an existing file was opened, `2` means it was newly created and `3` means it was overwritten. The answer to "did this file first appear in this session?" lives here.
- **Four timestamps.** Created (Create), last accessed (Last Access), last written (Last Write) and last changed (Last Change, a metadata change). The same MACB times you know from disk forensics are visible **on the network**.
- **Size** (End Of File) and **FileId**. Every READ, WRITE and CLOSE that follows refers to this file by that FileId.
- **MaximalAccess** (when the request includes that context). The server tells you the **maximum rights this account could have** on the file. It's what the account was able to do, not what it did, so use it to judge questions like "could this account delete or change files on this share?"

**[Caution] Follow TCP Stream won't rebuild the file.** Unlike HTTP, SMB carries file contents in pieces across many READ and WRITE messages, and every piece has an SMB2 header (64 bytes) and command structure wrapped around it. The order of the pieces is set by the file offset (the Offset field), not by the order of the byte stream. Save the whole TCP stream and you get a useless lump with headers mixed in. To get files out you need a tool that understands SMB (Wireshark's Export Objects → SMB, or Zeek's file extraction), which is covered in [Lesson 3.10](lab-smb-file-recovery.md).

## 5. A small example: an ordinary session on a file server { #small-example }

### 5.1 The lab and the session { #lab-setup }

**Goal.** User `jkim` opens the `projects` share on the file server from their own PC (`pc15`), downloads one file, uploads another and renames it, and deletes a third. We create and capture that session. You need to know what ordinary work looks like in packets before you can pick out anything odd later.

The file server `fs01` has two shares. `projects` is a normal share used by `jkim` and `yhan`; `hr` is usable only by `jkim` and **requires encryption** (we use it in section 6.1). The practice server is a standalone server that isn't joined to the domain, so users authenticate with **NTLM** against local accounts created on the server. On a domain file server you'd normally see Kerberos (lesson 3.8) instead, and a Kerberos service ticket request for `cifs/server` would come first rather than an NTLM user name.

The capture took only the file server's traffic from the bridge.

```bash
dumpcap -q -i br-lab -P -f 'host 10.10.1.20' -w smb.pcap
```

- `-i br-lab`: capture on the practice network's bridge. All PC and server traffic passes through it.
- `-P`: save as pcap rather than pcapng, which is easier to swap between tools.
- `-f 'host 10.10.1.20'`: capture filter. Keep only packets involving the file server.
- `-q`, `-w smb.pcap`: run quietly and write to this file.

The session was created on `pc15` with this command.

```sh
smbclient //fs01.corp.example/projects -U 'jkim%Practice-Only-2' --use-kerberos=disabled -c '
  ls;
  cd plans; ls; get design-v3.bin got-design-v3.bin;
  cd ../reports; put meeting-notes.txt meeting-notes.txt;
  rename meeting-notes.txt 2026-12-10-notes.txt;
  del q4-draft.txt;
  ls'
```

- `//fs01.corp.example/projects`: connect to the `projects` share on the file server. It's the same as `\\fs01.corp.example\projects` in File Explorer.
- `-U 'jkim%Practice-Only-2'`: the practice account and password. Don't put passwords on the command line in a real environment; they end up in the process list and shell history.
- `--use-kerberos=disabled`: authenticate with NTLM rather than Kerberos. Needed because the practice server isn't joined to the domain.
- `ls` and `cd`: list and move between folders. In packets these become CREATE (opening a folder) and QUERY_DIRECTORY.
- `get design-v3.bin got-design-v3.bin`: download a file from the server (READ).
- `put meeting-notes.txt …`: upload a file from my PC (CREATE and WRITE).
- `rename …`: rename the uploaded file (SET_INFO).
- `del q4-draft.txt`: delete a file on the server (CREATE with Delete On Close).

### 5.2 Negotiation and authentication { #read-negotiate }

**Goal.** Confirm the version and security level of this connection, and who authenticated.

First, skim the SMB packets on the first connection (`tcp.stream==0`) in order.

```bash
tshark -r smb.pcap -Y 'tcp.stream==0 && smb2' -T fields -e frame.number -e _ws.col.Info | head -16
```

- `-Y 'tcp.stream==0 && smb2'`: show only SMB2 packets on the first TCP connection.
- `-T fields -e frame.number -e _ws.col.Info`: print just the frame number and Wireshark's Info column.

**(Actual output)**

```text
4	Negotiate Protocol Request
6	Negotiate Protocol Response
8	Session Setup Request, NTLMSSP_NEGOTIATE
9	Session Setup Response, Error: STATUS_MORE_PROCESSING_REQUIRED, NTLMSSP_CHALLENGE
10	Session Setup Request, NTLMSSP_AUTH, User: CORP\jkim
11	Session Setup Response
12	Tree Connect Request Tree: \\fs01.corp.example\IPC$
13	Tree Connect Response
14	Ioctl Request FSCTL_DFS_GET_REFERRALS, File: \fs01.corp.example\projects
15	Ioctl Response, Error: STATUS_NOT_FOUND
16	Tree Disconnect Request
17	Tree Disconnect Response
18	Tree Connect Request Tree: \\fs01.corp.example\projects
19	Tree Connect Response
20	Create Request File: 
21	Create Response File: 
```

**Interpretation.** The session setup goes back and forth twice. `STATUS_MORE_PROCESSING_REQUIRED` in the first response looks like an error, but it's **a normal "come back once more" signal**. NTLM has three steps (NEGOTIATE → CHALLENGE → AUTH), so this order always appears. Next the client goes into `IPC$` and asks `FSCTL_DFS_GET_REFERRALS`, which is a check: "Is `projects` a DFS path (a feature that ties several servers together under one name)?" The practice server isn't DFS, so it answers `STATUS_NOT_FOUND`, and the client leaves `IPC$` and enters the real share, `projects`. **The `IPC$` connection and the DFS check are noise that appears with every ordinary connection.**

Now pull out the version and security level as fields.

```bash
tshark -r smb.pcap -Y 'tcp.stream==0 && smb2.cmd==0' -T fields -E separator='|' \
  -e frame.number -e smb2.flags.response -e smb2.dialect -e smb2.sec_mode.sign_required \
  -e smb2.negotiate_context.cipher_id -e smb2.negotiate_context.signing_id
```

- `smb2.cmd==0`: NEGOTIATE requests and responses.
- `smb2.flags.response`: `True` for a response.
- `smb2.dialect`: in the request, the list of versions the client knows; in the response, the version the server picked.
- `smb2.sec_mode.sign_required`: whether signing is required.
- `smb2.negotiate_context.cipher_id`, `…signing_id`: the cipher and signing algorithm numbers in the 3.1.1 negotiate contexts.

**(Actual output)**

```text
4|False|0x0210,0x0300,0x0302,0x0311|False|0x0002,0x0001,0x0004,0x0003|0x0002,0x0001,0x0000
6|True|0x0311|False|0x0002|0x0002
```

**Interpretation.** The client offered 2.1, 3.0, 3.0.2 and 3.1.1 (it left out SMB1 and 2.0.2 from the start), and the server chose **3.1.1**. For ciphers, the client offered AES-128-GCM (`0x0002`), AES-128-CCM (`0x0001`), AES-256-GCM (`0x0004`) and AES-256-CCM (`0x0003`) in that order, and the server chose **AES-128-GCM**. The signing algorithm is AES-GMAC (`0x0002`). But neither side **requires** signing (`False`). In fact, only 5 of the 98 SMB2 packets on this connection were signed: the final session setup response and the tree connect requests and responses. SMB 3.1.1 has those few messages signed to confirm nothing was tampered with during negotiation; the rest went unsigned. And although a cipher was agreed, this share doesn't require encryption, so **everything is visible**. As section 9 explains, the Windows 11 24H2 and Windows Server 2025 defaults would have required signing. That's a difference from the practice server (the default for a Samba 4.19 standalone server).

Finally, let's see who authenticated.

```bash
tshark -r smb.pcap -Y 'ntlmssp.messagetype==3' -T fields -E separator='|' \
  -e frame.number -e tcp.stream -e ntlmssp.auth.domain -e ntlmssp.auth.username -e ntlmssp.auth.hostname
```

- `ntlmssp.messagetype==3`: only NTLM's third message (AUTH), which carries the user details.
- `ntlmssp.auth.domain`, `…username`, `…hostname`: the domain, user and computer name the client wrote in.

**(Actual output)**

```text
10|0|CORP|jkim|PC15
133|1|CORP|jkim|PC15
```

**Interpretation.** On both connections (0 and 1), `CORP\jkim` authenticated from computer `PC15`. As we saw in lesson 3.8, these three values are **filled in by the client itself**, so a tool can put whatever it likes there. Check the computer name against the DHCP records for the source address, and the user name against the server's logon records (4624).

### 5.3 Reading the command flow { #read-commands }

**Goal.** Lay out what happened in the session line by line and link up account, share and file.

The Info column is easy for people to read, but for working with it as a table it's better to pull out separate fields. We look only at requests, and leave out the noisy CLOSE (6), QUERY_DIRECTORY (14) and QUERY_INFO (16).

```bash
tshark -r smb.pcap \
  -Y 'tcp.stream==0 && smb2.flags.response==0 && smb2.cmd!=6 && smb2.cmd!=14 && smb2.cmd!=16' \
  -T fields -E separator='|' -e frame.number -e smb2.cmd -e smb2.sesid -e smb2.tid \
  -e smb2.fid -e smb2.filename -e smb2.write_length -e smb2.read_length
```

- `smb2.flags.response==0`: keep only requests. Requests carry the names and lengths.
- `smb2.cmd!=6 && …`: drop listings, info queries and closes to cut the line count. In a real investigation these matter too, so look at them separately once.
- `smb2.sesid`, `smb2.tid`, `smb2.fid`: the session, tree and open-file numbers (the chain in Figure 1).
- `smb2.filename`: the file name in CREATE; in SET_INFO, the new name.
- `smb2.write_length`, `smb2.read_length`: the lengths written and read.

**(Actual output)**

```text
4|0|0x0000000000000000|0x00000000||||
8|1|0x0000000000000000|0x00000000||||
10|1|0x0000000015970c36|0x00000000||||
12|3|0x0000000015970c36|0x00000000||||
14|11|0x0000000015970c36|0x403d1d82|ffffffff-ffff-ffff-ffff-ffffffffffff|||
16|4|0x0000000015970c36|0x403d1d82||||
18|3|0x0000000015970c36|0x00000000||||
20|5|0x0000000015970c36|0x4c7e8da3||||
28|5|0x0000000015970c36|0x4c7e8da3||||
34|5|0x0000000015970c36|0x4c7e8da3||plans||
38|5|0x0000000015970c36|0x4c7e8da3||plans||
46|5|0x0000000015970c36|0x4c7e8da3||plans||
52|5|0x0000000015970c36|0x4c7e8da3||plans\design-v3.bin||
56|8|0x0000000015970c36|0x4c7e8da3|11f13ff8-0000-0000-9cb1-110e00000000|||307200
76|5|0x0000000015970c36|0x4c7e8da3||reports||
80|5|0x0000000015970c36|0x4c7e8da3||reports\meeting-notes.txt||
82|9|0x0000000015970c36|0x4c7e8da3|64da9944-0000-0000-67dd-4a1600000000||3600|
87|5|0x0000000015970c36|0x4c7e8da3||reports\meeting-notes.txt||
89|17|0x0000000015970c36|0x4c7e8da3|3ea1aa05-0000-0000-ddc0-dc5e00000000|reports\2026-12-10-notes.txt||
93|5|0x0000000015970c36|0x4c7e8da3||reports||
97|5|0x0000000015970c36|0x4c7e8da3||reports\q4-draft.txt||
105|5|0x0000000015970c36|0x4c7e8da3||reports||
113|5|0x0000000015970c36|0x4c7e8da3||reports||
119|4|0x0000000015970c36|0x4c7e8da3||||
```

**Interpretation.** Let's follow the chain line by line.

- Frames 4–10: negotiate (0) and session setup (1). From frame 10 the SessionId `0x…15970c36` is attached. That number is `jkim` (frame 10 in section 5.2).
- Frames 12–16: enter `IPC$` (TreeId `0x403d1d82`), ask about DFS (11) and leave (4). The IOCTL's FileId being all `f`s means "not a particular file".
- Frame 18: enter `projects`. From here on, TreeId `0x4c7e8da3` on every line is `projects`.
- Frames 52 → 56: open `plans\design-v3.bin` (5) and read 307,200 bytes with FileId `11f13ff8-…` (8). Notice that **the READ line has no file name**. The name is only in the CREATE at frame 52, and it's linked through the FileId returned in the response at frame 53.
- Frames 80 → 82: create `reports\meeting-notes.txt` (5) and write 3,600 bytes with a different FileId (9). This file went **up** from the user PC to the server.
- Frames 87 → 89: open the same file again and rename it to `reports\2026-12-10-notes.txt` with SET_INFO (17). On this line, `smb2.filename` is **the new name**. In the Info column it shows as `SMB2_FILE_RENAME_INFO … NewName:…`.
- Frame 97: just a single CREATE opening `reports\q4-draft.txt`. Going by command names alone, there's no trace of a delete. Expand this request, though, and the desired access is `0x00010000` (DELETE) and Create Options is `0x00001000` (Delete On Close). It's **an open that deletes the file the moment it's closed**.
- Frame 119: leave the share.

Wireshark remembers the link between FileId and name for you, so in the Info column it adds `File: plans\design-v3.bin` to the READ at frame 56. But that only works **when the CREATE is in the same capture**. If the session started before the capture, the READ is left with just a FileId. In that case you have to find the name through other requests with the same FileId (a QUERY_INFO response sometimes carries the name) or through server-side records (5145).

**Figure 2. Flow of the practice session**

```mermaid
sequenceDiagram
    participant P as pc15<br/>10.10.6.15
    participant F as fs01<br/>10.10.1.20
    P->>F: NEGOTIATE (offers 2.1, 3.0, 3.0.2, 3.1.1)
    F-->>P: 3.1.1, AES-128-GCM, signing not required
    P->>F: SESSION_SETUP (NTLMSSP_NEGOTIATE)
    F-->>P: Once more please (CHALLENGE)
    P->>F: SESSION_SETUP (AUTH, jkim, PC15)
    F-->>P: Success, SessionId
    P->>F: TREE_CONNECT IPC$ then DFS check
    P->>F: TREE_CONNECT projects
    F-->>P: TreeId
    P->>F: CREATE design-v3.bin
    F-->>P: FileId, size, four timestamps
    P->>F: READ 307200 bytes
    P->>F: CREATE and WRITE meeting-notes.txt
    P->>F: SET_INFO rename
    P->>F: CREATE q4-draft.txt (Delete On Close)
    P->>F: CLOSE, TREE_DISCONNECT
```

**What to look for:** the account appears once in the third round trip (AUTH), the share once in TREE_CONNECT, and the file name once in CREATE. After that only numbers go back and forth. And "upload", "download", "rename" and "delete" show up as WRITE, READ, SET_INFO and an option of CREATE respectively.

### 5.4 File times and size { #macb }

**Goal.** Read a file's times and size from a CREATE response and judge what those values tell us.

```bash
tshark -r smb.pcap -Y 'frame.number==53' -O smb2 \
  | grep -E "Create Action|Create:|Last |End Of File|File Id"
```

- `-Y 'frame.number==53'`: the response to the CREATE request at frame 52.
- `-O smb2`: expand only the SMB2 layer in detail.
- `grep -E …`: keep only the result, the four timestamps, the size and the FileId.

**(Actual output)**

```text
        Create Action: The file existed and was opened (1)
        Create: Nov  2, 2026 10:15:00.000000000 UTC
        Last Access: Dec  9, 2026 19:48:13.228309100 UTC
        Last Write: Nov  2, 2026 10:15:00.000000000 UTC
        Last Change: Nov  2, 2026 10:15:00.000000000 UTC
        End Of File: 307200
            File Id: 11f13ff8-0000-0000-9cb1-110e00000000
```

**Interpretation.** The file already existed (Create Action 1), was last modified at 10:15 on 2026-11-02 (UTC) and is 307,200 bytes. That size matches the length of the READ at frame 56, so we can say **the whole file was read in one go**. Doing the same for the response to frame 80 (frame 81) gives a Create Action of `2` (newly created), which tells us `meeting-notes.txt` first appeared in this session.

There are things to be careful about when reading the times. Last Access (19:48:13) is about a minute before this session (19:49:32). That's when I read the file on the server while setting up the exercise. Last-access times change **whoever reads the file and with whatever tool**, and depending on operating-system settings they may not be updated at all or only lazily, so they're weak evidence. The "created" time can also differ from reality depending on the server's file system and settings; the practice server (Samba) reported it as identical to the modified time. Remember that times seen on the network are **whatever the server reported at that moment**, and where possible check them against records on the server's disk.

### 5.5 Viewing it in Zeek { #zeek-view }

Once you've read one session in depth with tshark, Zeek is handier for sweeping through many sessions at once. Feeding the same pcap to Zeek produces several SMB-related logs.

```bash
docker run --rm -v "$PWD":/w -w /w/z zeek/zeek:9.0.1 zeek -C -r ../smb.pcap
```

- `docker run --rm -v "$PWD":/w -w /w/z`: mount the current folder as `/w` in the container and run in the subfolder `z` so the logs gather there.
- `zeek -C -r ../smb.pcap`: read the pcap. `-C` ignores checksum errors (common because of offloading on the capture host).

This produced `conn.log`, `ntlm.log`, `smb_mapping.log`, `smb_files.log` and `files.log`. First, the share connections.

```bash
zeek-cut -u -D "%H:%M:%S" ts id.orig_h path share_type < smb_mapping.log
```

- `-u -D "%H:%M:%S"`: print times as UTC hours:minutes:seconds.

**(Actual output)**

```text
19:49:32	10.10.6.15	\\\\fs01.corp.example\\IPC$	PIPE
19:49:32	10.10.6.15	\\\\fs01.corp.example\\projects	DISK
19:49:35	10.10.6.15	\\\\fs01.corp.example\\IPC$	PIPE
19:49:35	10.10.6.15	\\\\fs01.corp.example\\hr	DISK
```

Next, the file actions.

```bash
zeek-cut -u -D "%H:%M:%S" ts id.orig_h id.resp_h action name size prev_name < smb_files.log
```

**(Actual output)**

```text
19:49:32	10.10.6.15	10.10.1.20	SMB::FILE_OPEN	<share_root>	0	-
19:49:32	10.10.6.15	10.10.1.20	SMB::FILE_OPEN	plans	0	-
19:49:32	10.10.6.15	10.10.1.20	SMB::FILE_OPEN	plans\\design-v3.bin	307200	-
19:49:32	10.10.6.15	10.10.1.20	SMB::FILE_OPEN	reports	0	-
19:49:32	10.10.6.15	10.10.1.20	SMB::FILE_OPEN	reports\\meeting-notes.txt	0	-
19:49:32	10.10.6.15	10.10.1.20	SMB::FILE_OPEN	reports\\meeting-notes.txt	3600	-
19:49:32	10.10.6.15	10.10.1.20	SMB::FILE_RENAME	reports\\2026-12-10-notes.txt	3600	reports\\meeting-notes.txt
19:49:32	10.10.6.15	10.10.1.20	SMB::FILE_OPEN	reports	0	-
19:49:32	10.10.6.15	10.10.1.20	SMB::FILE_OPEN	reports\\q4-draft.txt	22	-
19:49:32	10.10.6.15	10.10.1.20	SMB::FILE_DELETE	reports\\q4-draft.txt	22	-
19:49:32	10.10.6.15	10.10.1.20	SMB::FILE_OPEN	reports	0	-
19:49:32	10.10.6.15	10.10.1.20	SMB::FILE_OPEN	reports	0	-
```

Finally, the authentication and file transfer records.

```bash
zeek-cut -u -D "%H:%M:%S" ts id.orig_h username hostname domainname server_nb_computer_name server_dns_computer_name success < ntlm.log
zeek-cut -u -D "%H:%M:%S" ts source is_orig filename mime_type seen_bytes total_bytes < files.log
```

**(Actual output)**

```text
19:49:32	10.10.6.15	jkim	PC15	CORP	FS01	vm	T
19:49:35	10.10.6.15	jkim	PC15	CORP	FS01	vm	T
19:49:32	SMB	F	plans\\design-v3.bin	-	307200	307200
19:49:32	SMB	T	reports\\meeting-notes.txt	text/plain	3600	-
```

**Interpretation.**

- `smb_mapping.log` records each TREE_CONNECT as a line. With the share path and type (`DISK` for a file share, `PIPE` for `IPC$`), it gives you a list of **"who went into which share"**. The account isn't in this log, so link it via the same `uid` (connection ID) in `ntlm.log` or `kerberos.log`.
- `smb_files.log` records file actions. Renames appear as `SMB::FILE_RENAME` with `prev_name` (the old name), and deletes as `SMB::FILE_DELETE`, which saves you digging through the options in tshark. However, it **doesn't distinguish reads from writes**; both are logged as `FILE_OPEN`. Use `is_orig` in `files.log` to tell what was read and what was written: `F` is the responder side (server → client, a download) and `T` is the originator side (client → server, an upload).
- When `seen_bytes` equals `total_bytes` in `files.log`, the whole file went past. The uploaded file has `-` for `total_bytes`, because the writing side doesn't announce the full size in advance. The hash columns are empty with the default configuration. Settings for recording hashes and extracting files are covered in lesson 3.10.
- `server_dns_computer_name` in `ntlm.log` is `vm` because the operating-system host name of the container running the practice server came through as is. The server writes its own names into the NTLM CHALLENGE, and they can differ from the name used in the share path (`fs01.corp.example`). In real investigations this field is sometimes used to confirm **the real server name behind an address**.
- The `hr` lines appear in `smb_mapping.log` but not once in `smb_files.log` or `files.log`. Section 6.1 explains why.

## 6. Conditioned examples { #conditions }

### 6.1 A share that requires encryption { #encrypted-share }

**Condition.** This time the same user went into the `hr` share, which is set to `smb encrypt = required`, and downloaded one file. This is the second connection (`tcp.stream==1`).

```bash
tshark -r smb.pcap -Y 'tcp.stream==1 && smb2 && frame.number>=141' -T fields -e frame.number -e _ws.col.Info
```

**(Actual output)** (19 lines in the middle have the same shape and are trimmed)

```text
141	Tree Connect Request Tree: \\fs01.corp.example\hr
142	Tree Connect Response
143	Encrypted SMB3
144	Encrypted SMB3
145	Encrypted SMB3
...
166	Encrypted SMB3
167	Encrypted SMB3
```

**Interpretation.** Negotiation, session setup and the TREE_CONNECT to `hr` are in plain text. The share flags in the response at frame 142 include `Encrypted data required: True`, and from frame 143 every SMB packet (24 of them) is `Encrypted SMB3`, that is, ciphertext wrapped in a **transform header**. We can't tell which file was opened, how much was read, or whether anything was deleted or renamed. That's why Zeek's `smb_files.log` and `files.log` had no `hr` records.

Some things still remain, though. Expand frame 143 and you see this.

```bash
tshark -r smb.pcap -Y 'frame.number==143' -O smb2 | sed -n '/SMB2 Transform/,$p' | head -14
```

**(Actual output)**

```text
    SMB2 Transform Header
        ProtocolId: 0xfd534d42
        Signature: f1a33684ae3ed48c52a5fcbad9785777
        Nonce: 0100000000000000eda1a40600000000
        Message size: 121
        Reserved: 0000
        Flags: 0x0001, Encrypted
            .... .... .... ...1 = Encrypted: True
        Session Id: 0x00000000080e9378 Acct:jkim Domain:CORP Host:PC15
            [Account: jkim]
            [Domain: CORP]
            [Host: PC15]
            [Authenticated in Frame: 134]
    Encrypted SMB3 data
```

The transform header carries the **SessionId** and the **ciphertext size** (Message size) in plain text. The account, domain and computer name in square brackets aren't values from the header; Wireshark remembered the session setup with the same SessionId (frame 134) and added them. Bracketed fields like these aren't in the packet, but display filters still match on them. For example, `smb2.acct == "jkim"` shows every packet in that account's sessions, encrypted ones included. In a capture where Wireshark never saw the session setup (one that starts mid-session), these fields are empty. In short, even on an encrypted share you can still see **who (session setup), which share (TREE_CONNECT), when, and how much was exchanged (sizes and times)**. If encryption is applied to the whole server rather than per share, everything from TREE_CONNECT onwards is encrypted, the share name disappears too, and only the account is left.

### 6.2 Trying to connect with SMB1 { #smb1-refused }

**Condition.** The client was forced to use only SMB1 and tried to connect to the same server. Old devices and old tools look like this.

```bash
smbclient //fs01.corp.example/projects -U 'jkim%Practice-Only-2' --use-kerberos=disabled \
  --option='client min protocol=NT1' -m NT1 -c 'ls'
```

- `--option='client min protocol=NT1'`, `-m NT1`: pin both the lowest and highest version to SMB1 (`NT1`).

**(Actual output)** (client screen)

```text
smbXcli_negprot_smb1_done: No compatible protocol selected by server.
Protocol negotiation to server fs01.corp.example (for a protocol between NT1 and NT1) failed: NT_STATUS_INVALID_NETWORK_RESPONSE
```

**(Actual output)** (`tshark -r smb.pcap -Y 'tcp.stream==2 && smb' -O smb | grep -E "Dialect|Selected Index|Requested"`)

```text
        Requested Dialects
            Dialect: NT LANMAN 1.0
                Buffer Format: Dialect (2)
            Dialect: NT LM 0.12
                Buffer Format: Dialect (2)
        Selected Index: -1, server does not support any of the listed dialects
```

**Interpretation.** The client offered two SMB1 dialects and the server answered `Selected Index: -1`, meaning "I don't know any of these". Since Samba 4.11, the default minimum version for both server and client is SMB 2.0.2, so it won't accept SMB1. In Zeek's `conn.log`, this connection appears only as a short connection with an empty `service` column (66 bytes sent, 41 bytes received). **A failed SMB1 attempt doesn't appear in Zeek's SMB logs**, so to find devices using SMB1 you need to filter on `smb` (SMB1) in tshark, or look at the Windows events in section 9 (SmbClient 32000 and 32002).

## 7. Noise and signals { #noise-and-signals }

### 7.1 Everyday noise { #noise }

Most SMB on a domain network is **not done by people**. These are the repeating patterns worth filtering out before you start.

- **Group policy.** Every 90 minutes (plus a random delay of 0–30 minutes), domain PCs read `GPT.INI` from the domain controller's `SYSVOL` share to check whether policy has changed. Logon scripts are read from `NETLOGON`.
- **`IPC$` and the DFS check.** As we saw in section 5.2, these appear every time a share is entered.
- **Share listings and printers.** Opening a server in File Explorer asks for the share list over the `srvsvc` pipe on `IPC$`, and printing uses the `spoolss` pipe.
- **Folder change notifications.** CHANGE_NOTIFY stays pending for as long as an Explorer window is open.
- **Automatic sync.** Folder redirection, offline files, backup agents and antivirus update shares, which read and write set paths at set times.

Filtering is simple. Count by share path in `smb_mapping.log` and by name in `smb_files.log`, and get to know what appears **at the same time, in the same shape, every day** first. It's the same idea as looking at the normal shape of the flows in a chart in lesson 3.4.

### 7.2 Patterns worth a closer look { #signals }

Nothing on its own lets you say "compromise". The **more** of these patterns overlap, the closer you look.

- **Unusual direction.** The normal direction for SMB is "PC → server". 445 between PCs, or **from a server to a PC**, is rare. The "database server → admin PC" in section 1 is exactly this.
- **Admin shares.** It's uncommon for a personal account to connect to admin shares such as `C$` and `ADMIN$` (hidden shares whose names end in `$`). Remote admin tools upload an executable to `ADMIN$` and create and start a service over the `svcctl` pipe on `IPC$`. Zeek records these RPC calls in `dce_rpc.log` with `svcctl` and the operation name (`CreateServiceW` and so on). The target machine keeps a service installation record (7045, 4697).
- **Many targets in a short time.** One source connecting briefly to 445 on several machines in turn within a few minutes. Like 02:11 in section 1, this can be checking access rights or spreading.
- **Repeated failures.** `STATUS_LOGON_FAILURE` (authentication failure), `STATUS_ACCESS_DENIED` (no permission) and `STATUS_BAD_NETWORK_NAME` (no such share) repeating across many accounts or share names point to guessing and exploration.
- **Mass reads, mass writes and renames.** Reading lots of files in one session outside business hours suggests collection. Reading a file (READ), writing it back at the same size (WRITE) and changing its extension (SET_INFO), thousands of times over, should make you suspect **ransomware encryption**.
- **Odd accounts.** An account that doesn't normally use that server, a local account whose NTLM domain field is a **computer name** rather than the domain name, or interactive use of a service account.
- **An account turning up on the wrong machine.** NTLM authentication messages carry a **workstation name** alongside the account. If an account that normally only connects from its owner's PC appears with another PC's or a server's name (or source IP), suspect **pass-the-hash**, where a stolen password hash is used to authenticate. The same goes for an admin account showing up from several sources in a short time. Check it against 4624 (logon type 9 and others) or 4648 records on the source machine.
- **A client walking an entire share.** If one session runs QUERY_DIRECTORY folder after folder and hundreds or thousands of FileIds are opened and closed, that's the shape of someone looking around (reconnaissance) or copying a whole share. Antivirus scans of network drives, backups and indexing services look exactly the same, though, so check first whether that account and source belong to such a service.

### 7.3 Server-side records { #server-events }

Check what you saw on the network against the server's event logs. As in lesson 3.8, they're only there if the audit policy is switched on.

| Event | Where it's logged | Meaning | Use in an investigation |
| --- | --- | --- | --- |
| 4624 | Security | Successful logon. SMB access is **logon type 3** (network) | Account, source address, authentication method (Kerberos/NTLM) |
| 5140 | Security | A network share was accessed (File Share auditing) | Share name, account, source address. Pairs with TREE_CONNECT |
| 5145 | Security | Access to a file or folder within a share was checked (Detailed File Share auditing) | **Relative path and requested rights** (write, delete and so on). Very high volume |
| 5142, 5143, 5144 | Security | A share was added, modified or deleted | Temporary shares created by an attacker |
| 7045 | System | A service was installed (Service Control Manager) | Name and executable path of a remote service created via `svcctl` |
| 4697 | Security | A service was installed (Security System Extension auditing) | The same as 7045, in the Security log |

Because 5145 is logged inside the server even for encrypted SMB, it's **the most important supplementary record** when file names vanish from the network, as in section 6.1. It's very high volume, though, so many organisations don't leave it on all the time. Check whether it's enabled first.

## 8. Interpretation in a real investigation { #in-practice }

Let's write up the Thursday early hours from section 1 in two parts: where we stand now with only flows, and what we'd have with SMB packets or server records.

**① Observed facts.** At 02:11 on 2026-11-12, the admin PC `10.10.5.12` opened one connection of about a second to port 445 on each of four servers (7–9 KB each). From 02:40 to 02:51, the database server `10.10.1.50` opened five connections to the admin PC's port 445, and the database side sent about 515 MB. From 03:20, the user PC `10.10.6.23` opened connections to the admin PC's port 445 and received a similar amount from the admin PC's side.

**② Hypothesis.** Someone in control of the admin PC may have checked at 02:11 whether they could reach the servers' admin shares, then **pushed** data from the database server into a share on the admin PC (an SMB write from a server to a PC), and then **pulled** it from the user PC. Given five connections of similar size, the data may have been moved as several files. But from the flows alone we can't say this wasn't a backup job or legitimate admin work.

**③ Conclusions that need further evidence.** With packets, we'd fill in the answers using this lesson's method. First check the version and whether it was encrypted from the negotiate response. Then find the **account** in the session setup (user, domain and computer name with NTLM; with Kerberos, the account on the `cifs/` service ticket as in lesson 3.8), the **share path** in TREE_CONNECT (`\\10.10.5.12\C$`, or a newly created share?), the **file names** and Create Action (newly created?) in CREATE, and the **size of each file** from the sum of WRITE lengths. If the 03:20 session READ files with the same names and sizes, we can say "the files that came from the database server went to the user PC", and extracting the files and comparing hashes with the method in lesson 3.10 makes that firmer. With no packets, or encrypted ones, look in the admin PC's Security log at that time for 4624 (type 3, sources `10.10.1.50` and `10.10.6.23`) for the account, 5140 for the share, 5145 (if enabled) for file paths, and 5142 for whether a share was newly created. For the short 02:11 connections, the target servers' 4624, 5140 and 7045 tell you whether someone "just had a look" or created a service.

Here's the order of checks when looking at SMB.

1. Gather SMB connections using `service` in `conn.log`, and pick out the unusual ones by direction (who opened it) and size.
2. Look at the version and whether it's encrypted in the negotiate response. That decides what you'll be able to see.
3. Confirm the account in the session setup and the share in TREE_CONNECT (`ntlm.log`, `kerberos.log`, `smb_mapping.log`).
4. Read file actions from CREATE names, options and Create Action, and amounts from READ and WRITE lengths (`smb_files.log`, `files.log`).
5. Link FileId and SessionId only within their session. Across sessions, link by name and time.
6. Check against the server's 4624, 5140, 5145 and 7045, and note in the report what you couldn't see (encryption, sessions that started before the capture).

## 9. 2026 supplement { #updates-2026 }

- **[Changed] SMB signing required by default** (checked: 2026-12-09). From Windows 11 24H2 and Windows Server 2025, signing is required by default on all inbound and outbound SMB connections. Before that, signing was required only for things like connections to a domain controller's `SYSVOL` and `NETLOGON`. Signing doesn't hide content, so **file names and data are still visible**. That said, if you see a connection between up-to-date Windows machines with `sign_required` set to `False`, as in section 5.2, someone may have lowered the policy or an old device may be in the mix. [SMB security hardening](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-security-hardening).
- **[Changed] Guest access blocked and client-side controls** (checked: 2026-12-09). From Windows 11 24H2, even Pro editions no longer allow guest connections or guest fallback. According to the same document, the SMB client can be stopped from using NTLM (off by default) and the minimum and maximum versions allowed can be set. The client can also now connect on **ports other than** 445, 443 and 5445. So the assumption that "you only need to watch 445" keeps getting weaker, and content-based recognition like Zeek's `service` column matters more.
- **[Changed] SMB over QUIC** (checked: 2026-12-09). Available in all editions from Windows Server 2025 (only Azure Edition in 2022). All of SMB, authentication included, goes inside a TLS 1.3 tunnel over UDP 443, so on the network **you only see a QUIC connection**. Clients usually use QUIC when TCP fails or when it's explicitly requested. Neither the account nor the share is visible on these connections, so server events and SMB server logs become almost the only record. [SMB over QUIC](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-over-quic).
- **[Caution] Encryption still isn't the default** (checked: 2026-12-09). Unlike signing, encryption has to be switched on by an administrator for a server or share, and the client can also be configured to require it. If an organisation has turned on encryption for sensitive shares, file names on those shares disappear from the network as in section 6.1. That's a good reason to recommend turning on 5140 and 5145 auditing before an incident happens.
- **[Changed] The exit of SMBv1** (checked: 2026-12-09). Windows 11 and Windows Server 2019–2025 don't have SMBv1 on a clean install. Windows 10 Home and Pro (1709) still have the SMBv1 client, but it removes itself if it isn't used for a total of 15 days. In the `Microsoft-Windows-SmbClient/Security` log, 32002 records that an SMB1 negotiate response was received, and 32000 records that the other side answered with SMB1 when this machine can't use SMB1. And **Windows Server 2028 Preview doesn't include SMBv1 at all, so it can't be installed or enabled.** [SMBv1 is not installed by default](https://learn.microsoft.com/en-us/windows-server/storage/file-server/troubleshoot/smbv1-not-installed-by-default-in-windows) (updated 2026-11-18).
- **[Supplement] Defaults on the practice server (Samba)** (checked: 2026-12-10, run for real). Since Samba 4.11, the default minimum version for both server and client is SMB 2.0.2 (section 6.2). The Samba 4.19 standalone server in this exercise didn't require signing, and encryption applied only to the share configured for it (`hr`). Linux-based NAS devices often use similar defaults, so don't assume Windows defaults apply to every SMB server in the organisation. [Samba 4.11.0 Release Notes](https://www.samba.org/samba/history/samba-4.11.0.html).

## 10. Summary { #summary }

- SMB is Windows' file sharing and also the channel for group policy, printing and remote administration. Lateral movement, data collection and ransomware often pass through it.
- The version is settled during negotiation. Encryption exists from 3.0, and 3.1.1 added pre-authentication integrity. Looking at the negotiate response first tells you what you'll be able to see on that connection.
- Signing only prevents tampering; it doesn't hide content. Encryption turns everything after TREE_CONNECT (per share) or after session setup (server-wide) into an opaque blob.
- The account appears once in session setup, the share once in TREE_CONNECT and the file name once in CREATE; after that only numbers (SessionId, TreeId, FileId) go back and forth. The numbers only mean something within that session.
- A delete is a CREATE with Delete On Close (or a delete-pending flag via SET_INFO), and a rename is SET_INFO. A CREATE response carries the Create Action, four timestamps and the size.
- Zeek's `smb_mapping.log` records share connections, `smb_files.log` records opens, renames and deletes, and `files.log` records transfer direction and size. Encrypted parts and failed SMB1 attempts aren't recorded.
- Check what you saw on the network against the server's 4624 (type 3), 5140, 5145 and 7045.

## Review questions { #review }

**Question 1. (Reading the negotiation)** In a 2026 capture, the SMB negotiate response between a user PC and the office multifunction printer shows `Dialect: 0x0202`. What can you say about this connection, and what would be worth checking?

??? success "Answer and explanation"
    It negotiated SMB 2.0.2, so the connection has **no encryption**. File names and content are all visible (scanned documents may be sitting there in full, so handle the pcap with care). It most likely picked 2.0.2 because the printer doesn't know anything higher. Check the device's firmware and settings (can a higher version be enabled?), and, in an environment where up-to-date Windows requires signing, whether anyone lowered the policy somewhere because of that device. If 2.0.2 turns up between PCs rather than a device, someone may have deliberately chosen a low version, so dig further.

**Question 2. (The numbers trap)** A pcap has two connections. On connection A, 2 MB was READ with FileId `0000000a-…`, and on connection B, 2 MB was also READ with the same FileId `0000000a-…`. A colleague says, "So they downloaded the same file twice." Are they right?

??? success "Answer and explanation"
    You can't tell from the number. A FileId only means something **within its session**, so the same number on a different connection can be a completely different file. That's common when a server assigns numbers simply. On each connection, find the **CREATE response** that returned that FileId and check the file name in the request and the share path for the TreeId. If name, share, size and modified time all match, it's likely the same file, and you can confirm it if, as in lesson 3.10, the files extracted from the two sessions have the same hash.

**Question 3. (Traces of a delete)** A user says, "I never deleted that file." In that day's SMB capture, the only requests with that file name are one CREATE and one CLOSE. How do you check whether it was deleted?

??? success "Answer and explanation"
    Expand the CREATE request and check whether **Desired Access includes DELETE (`0x00010000`)** and whether **Create Options has Delete On Close (`0x00001000`)** set. If both are there and the CLOSE that follows succeeded, the file was deleted the moment it was closed. The other way of deleting would show a SET_INFO request in between that sets the delete-pending flag (FileDispositionInformation). In Zeek's `smb_files.log` it shows straight away as `SMB::FILE_DELETE`. Then check the session's account and computer name, and look at the server's 5145 (delete access request) if it exists. To say "that user did it", though, you also need to confirm who was using that PC at the time.

**Question 4. (An encrypted session)** An SMB session to a file server is entirely `Encrypted SMB3` from straight after negotiation and session setup. You can't see a TREE_CONNECT either. What can and can't you tell from this session, and what fills the gaps?

??? success "Answer and explanation"
    Since even TREE_CONNECT is encrypted, this is **server-wide encryption**. What you can tell: source and destination, times, the negotiated version and cipher, the account from session setup (user, domain and computer name with NTLM; the account in the Kerberos records with Kerberos), and the amount and rhythm of the exchange from the SessionId and message sizes in the transform headers. What you can't tell: share names, file names and the kind of actions. Fill the gaps with the server's 5140 (share), 5145 (file paths and rights) and 4624 (logon), and also look at the server's file-system records and the endpoint's records.

**Question 5. (The shape of ransomware)** At 3 am, in one SMB session from a PC to a file server, the same pattern repeats 4,000 times in five minutes: CREATE → READ (full size) → WRITE (same size) → SET_INFO (append `.locked` to the name) → CLOSE. What do you do first, and what do you check?

??? success "Answer and explanation"
    Reading a file, writing it back at the same size and then changing the extension, over and over, is the classic shape of **ransomware encrypting a shared folder**. If it's still happening, first ask for containment to stop the damage: take that PC off the network or block the session's account. Then pull together the account and computer name from session setup, the start time and the first file, and the list of affected shares and files (`SMB::FILE_RENAME` and `prev_name` in `smb_files.log`). Also check whether the same account did the same thing to other servers, and what first got onto that PC (email, remote access, or working backwards with the method from lesson 3.5). The rename list feeds straight into scoping the recovery.

**Question 6. (Flows versus packets)** For "database server → admin PC 445, about 515 MB" in section 1, separate what you can say from flows alone and what needs SMB packets.

??? success "Answer and explanation"
    From flows alone: the database server **opened** connections to the admin PC's SMB port and the database side **sent** about 515 MB (the bidirectional view from lesson 3.5), the times and number of connections, and that this direction doesn't normally occur. That alone is a strong lead: "a bulk write from a server to an admin PC". What needs packets: whether the protocol really was SMB (`service`), which **account**, which **share** (an admin share or a new one), which **file names**, how many files and how much was written to each, and whether it was encrypted. Confirming whether what the user PC took at 03:20 was **the same files** (names, sizes, the hash comparison in lesson 3.10) also needs packets. Without packets, the admin PC's 4624, 5140 and 5145 fill in part of the picture.

## References { #references }

- Tools used in this environment: Samba 4.19.5 (Ubuntu 24.04 packages; standalone file server `smbd` and `smbclient`), dumpcap and tshark 4.2.2, Zeek 9.0.1 (official Docker image). Outputs were produced in the early hours of 2026-12-10 (KST).
- Microsoft, [\[MS-SMB2\]: Server Message Block (SMB) Protocol Versions 2 and 3](https://learn.microsoft.com/openspecs/windows_protocols/ms-smb2), in particular [1.7 Versioning and Capability Negotiation](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/fac3655a-7eb5-4337-b0ab-244bbcd014e8) (versions, signing and ciphers). Checked: 2026-12-09.
- Microsoft, [SMB security hardening](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-security-hardening), [SMB over QUIC](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-over-quic), [SMBv1 is not installed by default](https://learn.microsoft.com/en-us/windows-server/storage/file-server/troubleshoot/smbv1-not-installed-by-default-in-windows). Checked: 2026-12-09.
- Microsoft, [Event 5145](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-5145), [Audit Detailed File Share](https://learn.microsoft.com/windows/security/threat-protection/auditing/audit-detailed-file-share), [Event 5144](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-5144). Checked: 2026-12-09.
- Zeek, [SMB Logs (plus DCE-RPC, Kerberos, NTLM)](https://docs.zeek.org/en/master/reference/logs/smb.html). Checked: 2026-12-09.
- Wireshark Wiki, [SMB2](https://wiki.wireshark.org/SMB2). Checked: 2026-12-09.
- Samba, [Samba 4.11.0 Release Notes](https://www.samba.org/samba/history/samba-4.11.0.html) (default minimum protocol SMB2_02). Checked: 2026-12-09.
- On this site: [Zeek](../../../network/zeek/index.md), [Wireshark and tshark](../../../network/wireshark-tshark.md). In this series: [lesson 2.8, Zeek](../part-2/zeek.md), [lesson 2.11, Windows event logs](../part-2/windows-event-logs.md), [lesson 3.5](lab-lateral-movement.md), [lesson 3.8](windows-domain-exchange.md).

!!! note "About this page"
    A personal study note, rewritten in my own words from several learning resources. The practice file server, scripts and capture are my own, created and run by me, and the scenario, addresses and accounts are hypothetical.
