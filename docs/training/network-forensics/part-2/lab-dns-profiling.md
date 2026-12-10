---
title: "2.9 — Lab Guide: DNS Profiling, Anomalies and Scoping"
tags:
  - training
  - network-forensics
  - dns
  - zeek
  - jq
---

# 2.9 — Lab Guide: DNS Profiling, Anomalies and Scoping { #lab-dns-profiling }

!!! abstract "Scope of this lesson"
    - Drawing a segment's "normal" from one day of Zeek `dns.log`: who asks which resolver, how much, and for which types
    - Finding anomalies: resolver bypass, NXDOMAIN surges and DGAs, TXT tunnelling, a C2 waking up from `127.0.0.1`, look-alike domains
    - Separating them from **everyday noise**: the mail server's PTRs, typos, browsers' interception-detection queries
    - **Scoping**: starting from the names you found to locate other infected PCs and infection times
    - **Pivoting from a single threat intel IP**: IP → names whose answers contain it → PCs that asked → period per PC, what the cache hides when the collection point is outside the resolver, and, the other way round, the PCs outside the sensor's view that show up when the resolver asks more
    - Writing results up as facts, hypotheses, evidence still needed and observation limits

!!! note "Lab environment and notation"
    **(Actual output)** came from Zeek 9.0.1 (official Docker image), jq 1.7 and GNU coreutils in this environment. The lab pcap `office-dns.pcap` was **assembled by me** with dnspython to imitate **one day (2026-11-03, UTC)** of DNS in an office segment (94,324 packets). The collection point is **between clients and the internal resolver (`10.10.0.53`)** — lesson 2.6's "inside vantage point" — and the resolver's caching (TTLs counting down) is imitated too. Addresses are private and documentation addresses, domains are example domains, and all anomalous behaviour is **invented for practice**. Remember that assembled data is simpler and cleaner than the real thing. Step 9 (section 11) was added later; its data and environment are described at the start of that section.

## 1. The situation { #scenario }

**(Hypothetical)** A security appliance raised a vague alert: "a PC in the office segment is talking to an unknown outside address", without saying which PC or which address. A sensor in front of the internal resolver holds one day of pcap. Since DNS starts almost every connection (lesson 2.6), the goal is to **profile that day through DNS**, find what departs from normal, and from there **scope** the incident (which PCs, since when).

It's the same idea as lesson 2.4's HTTP profiling. Picture a local post office clerk. Knowing who usually sends letters where, they'd notice someone suddenly posting hundreds of letters a day to **addresses that don't exist** (a DGA), someone writing **cipher-like text** densely on the back of postcards (tunnelling), or someone skipping the post office to use **another town's postbox** (resolver bypass). Where it breaks: in DNS, "the letter's content" (the query name) can itself carry information, and when the post office answers from **memory** (the cache), nothing goes outside at all.

## 2. Lab guide { #how-to-use }

**Objectives**

1. Summarise each host's "normal" from a day of DNS (resolver, volume, types, response codes).
2. Find departures from normal and separate them from everyday noise.
3. Scope from the names and addresses found (other PCs, start times).
4. Report as facts, hypotheses, evidence still needed and limits.

**Preparation**

- Zeek (or a ready-made `dns.log`), jq, `sort`, `uniq`
- The lab pcap `office-dns.pcap`. The only lead is a vague alert that "some PC is odd".

Hash it on receipt and produce JSON logs with Zeek. The assembled pcap has correct checksums (no need for lesson 2.8's `-C`).

```bash
sha256sum office-dns.pcap
zeek -r office-dns.pcap LogAscii::use_json=T
jq -s 'map(.ts) | [min, max] | map(todate)' dns.log
jq -s 'length' dns.log
```

**(Actual output)**

```text
9519a551b4fb32efb03b45894076df3b8ee97a28fce1cf943cda0821d047f2d0  office-dns.pcap
[
  "2026-11-03T00:00:01Z",
  "2026-11-04T00:00:25Z"
]
47162
```

A full day, 47,162 query/response records. `-s` (slurp) reads all lines **into one array**, used here for the overall min, max and count. It loads the whole file into memory, so be careful with big logs. I didn't record a hash of `dns.log`: as lesson 2.8 showed, `uid`s change with every run, so the log file's hash differs even for the same pcap. As evidence, record the pcap's hash together with the processing conditions (Zeek 9.0.1, base scripts, JSON).

**Figure 2-1. Order of this lab** (top to bottom; each step looks again, from a different angle, at what the previous steps didn't filter out)

```mermaid
flowchart TD
    A["Step 1 · Who asks which resolver<br/>finding bypass"] --> B["Step 2 · Volume and types per host<br/>the normal shape"]
    B --> C["Step 3 · Response codes<br/>where NXDOMAINs pile up"]
    C --> D["Step 4 · Looking into the DGA<br/>rhythm and the single success"]
    D --> E["Step 5 · Distinct names and length<br/>tunnelling"]
    E --> F["Step 6 · A name's history<br/>the C2 waking up"]
    F --> G["Step 7 · Scoping<br/>from names to PCs"]
    G --> H["Step 8 · Look-alike domains"]
    H --> J["Step 9 · From a single threat intel IP<br/>IP → names → PCs → periods"]
    J --> I["Facts · hypotheses · evidence needed · limits"]
```

## 3. Step 1: who asks which resolver { #resolvers }

With the architecture from lesson 2.7, section 1, every PC should ask only the internal resolver `10.10.0.53`. Count the responders (`id.resp_h`).

```bash
jq -r '."id.resp_h"' dns.log | sort | uniq -c | sort -rn
jq -r 'select(."id.resp_h"!="10.10.0.53") | ."id.orig_h"' dns.log | sort | uniq -c
jq -r 'select(."id.resp_h"=="192.0.2.53") | .ts|todate' dns.log | sed -n '1p;$p'
```

**(Actual output)**

```text
  47122 10.10.0.53
     40 192.0.2.53
     40 10.10.9.9
2026-11-03T19:00:02Z
2026-11-03T19:58:53Z
```

One PC, `10.10.9.9`, asked the outside resolver `192.0.2.53` **directly**, 40 times between 19:00 and 19:59. That also means firewall policy didn't stop it. These queries **don't appear** in the internal resolver's records, so looking only at resolver logs would have missed them. They're visible because this sensor sits in front of the resolver.

Keep the interpretation open: a personal VPN, a hand-set DNS server, or malware evading internal controls. Look at what it asked too (`select(."id.resp_h"=="192.0.2.53") | .query`); in this data they were ordinary work site names. Record the bypass itself and revisit it during scoping in step 7.

## 4. Step 2: volume and type mix per host { #per-host }

Look at how many queries each host made and how the types mix. jq's `group_by` builds a per-host table in one go.

```bash
jq -s -r 'group_by(."id.orig_h")
  | map({h: .[0]."id.orig_h", n: length,
         t: (group_by(.qtype_name) | map({(.[0].qtype_name): length}) | add)})
  | sort_by(-.n) | .[:6][] | "\(.h)\t\(.n)\t\(.t)"' dns.log
```

Piece by piece:

- `-s` reads everything as one array; `group_by(."id.orig_h")` makes **groups per originating address** (an array of arrays).
- For each group, build `{h: address, n: count, t: counts per type}`. `t` regroups the group by `qtype_name`, makes `{"A": count}` pieces and merges them with `add`.
- `sort_by(-.n)` sorts by count, descending; `.[:6][]` takes the first six one by one and prints them as strings.

**(Actual output)**

```text
10.10.0.25	3436	{"MX":644,"PTR":2148,"TXT":644}
10.10.4.21	2381	{"A":1466,"AAAA":470,"HTTPS":445}
10.10.7.8	2001	{"A":779,"AAAA":473,"HTTPS":491,"TXT":258}
10.10.2.30	1970	{"A":967,"AAAA":506,"HTTPS":497}
10.10.1.26	1885	{"A":828,"AAAA":523,"HTTPS":534}
10.10.1.18	1856	{"A":823,"AAAA":501,"HTTPS":532}
```

How to read it:

- **`10.10.0.25`**: mostly PTR, with MX and TXT. That's lesson 2.6, section 3's **mail server shape**: a reverse lookup for each new connection, plus MX and SPF (TXT) checks for outgoing mail. In this segment that shape is **normal** (confirm it really is the mail server from the asset inventory).
- **User PCs** (`10.10.1.x` and others): A, AAAA and HTTPS in similar proportions, lesson 2.6's **user segment shape**.
- **`10.10.4.21`**: **noticeably more A** than other PCs (1,466 versus the 800s), with similar AAAA and HTTPS. Something is asking for A records on its own; step 3 looks at it.
- **`10.10.7.8`**: a user PC with **258 TXT queries**. No other user PC in the segment asks for TXT.

Counting only hosts that ask for TXT makes it clearer.

```bash
jq -r 'select(.qtype_name=="TXT") | ."id.orig_h"' dns.log | sort | uniq -c | sort -rn
```

**(Actual output)**

```text
    644 10.10.0.25
    258 10.10.7.8
```

Only the mail server (SPF checks) and `10.10.7.8`. A user PC asking for TXT already departs from this segment's normal. Step 5 looks at it.

## 5. Step 3: response codes, where NXDOMAINs pile up { #rcodes }

```bash
jq -r 'select(.rcode_name=="NXDOMAIN") | ."id.orig_h"' dns.log | sort | uniq -c | sort -rn | head -8
```

**(Actual output)**

```text
    581 10.10.4.21
    429 10.10.0.25
    225 10.10.5.17
     17 10.10.1.12
     12 10.10.2.30
     12 10.10.1.15
     12 10.10.1.11
     11 10.10.1.29
```

Three hosts stand out; the rest have 10–20 or so. First set aside **everyday NXDOMAINs**.

- **The mail server's failed PTRs**: of `10.10.0.25`'s 2,148 PTR queries, 1,719 were NOERROR and 429 NXDOMAIN (counted with `select(."id.orig_h"=="10.10.0.25" and .qtype_name=="PTR") | .rcode_name`). Many addresses have no reverse record, so **a mail server's NXDOMAINs are usually normal**.
- **Typos**: `docs.exmaple.com` 66, `exmaple.com` 47 and `wwww.example.com` 45 times, from various user PCs. Noise made by human fingers.
- **Three dotless single-word names**: 13 PCs each asked for **exactly three**, around the start of the working day.

```bash
jq -r 'select((.query|contains("."))|not) | [(.ts|strftime("%H:%M:%S")), ."id.orig_h", .query, .rcode_name] | @tsv' dns.log | head -6
```

**(Actual output)**

```text
08:35:04	10.10.1.25	olwjlphi	NXDOMAIN
08:35:04	10.10.1.25	gcanpgsm	NXDOMAIN
08:35:04	10.10.1.25	imtqpbfbv	NXDOMAIN
08:35:46	10.10.1.11	bbbdldnwessgw	NXDOMAIN
08:35:46	10.10.1.11	pxfcnlkjycme	NXDOMAIN
08:35:46	10.10.1.11	poigwxrdl	NXDOMAIN
```

Three random names of 7–15 letters within the same second, just before that PC's first activity: lesson 2.7, section 4.3's **browser interception-detection queries** (assume these PCs have the check enabled by enterprise policy). They look random, but we don't classify them as DGA.

`@tsv` turns an array into one tab-separated line, and `strftime("%H:%M:%S")` converts Unix time to an hours:minutes:seconds string in UTC.

Setting those three aside leaves `10.10.4.21` (581) and `10.10.5.17` (225).

## 6. Step 4: looking into the DGA { #dga }

Look at `10.10.4.21`'s NXDOMAIN names and times.

```bash
jq -r 'select(."id.orig_h"=="10.10.4.21" and .rcode_name=="NXDOMAIN") | .query' dns.log | sort | uniq -c | sort -rn | head -5
jq -r 'select(."id.orig_h"=="10.10.4.21" and .rcode_name=="NXDOMAIN") | .ts | strftime("%M")' dns.log | sort | uniq -c | sort -rn | head -3
```

**(Actual output)**

```text
     24 zlonpnqfgvxwg.com
     24 zgijpsilzextwebb.com
     24 zehzobjyazd.com
     24 upgshfkgdnqje.com
     24 ugcuulcwzj.com
    576 07
      3 18
      1 49
```

Each name appears **exactly 24 times a day**, and 576 of the 581 NXDOMAINs fall **at 7 minutes past every hour**. Some program asks the same list of names in turn at :07 every hour. With the names' shape (10–16 random lowercase letters + `.com`), this fits lesson 2.7, section 4's **DGA** hypothesis well; people don't look up 24 nonexistent domains at :07 every hour.

If it's a DGA, **one name on the list should succeed**. Look at NOERROR answers the same PC got at the same minute (:07).

```bash
jq -r 'select(."id.orig_h"=="10.10.4.21" and .rcode_name=="NOERROR" and (.ts|strftime("%M"))=="07") | .query' dns.log | sort | uniq -c | sort -rn | head -5
```

**(Actual output)**

```text
     24 owxdarkhbvi.com
      9 news.example.net
      6 update.example.com
      6 telemetry.example.net
      5 time.example.org
```

Only `owxdarkhbvi.com` succeeded **24 times**, once at :07 every hour; the rest are sites a person happened to open during that minute. The 09:07 batch shows the order.

```bash
jq -r 'select(."id.orig_h"=="10.10.4.21" and (.ts|strftime("%H:%M"))=="09:07") | [(.ts|strftime("%H:%M:%S")), .query, .rcode_name] | @tsv' dns.log | sed -n '15,20p'
```

**(Actual output)**

```text
09:07:13	brugcsbfehzqw.com	NXDOMAIN
09:07:13	sdpdxazvjckhiq.com	NXDOMAIN
09:07:14	zgijpsilzextwebb.com	NXDOMAIN
09:07:15	owxdarkhbvi.com	NOERROR
09:07:15	fljysaaludeuen.com	NXDOMAIN
09:07:16	szuvrwofhhw.com	NXDOMAIN
```

One success sits among the NXDOMAINs. Its answer (`select(.query=="owxdarkhbvi.com") | .answers`) was `203.0.113.99`. That address is likely the alert's "unknown outside address", which leads to the next evidence: `10.10.4.21` → `203.0.113.99` in firewall and NetFlow records.

!!! tip "Why does it keep asking after succeeding?"
    The program in this data asks the whole list every hour even after a success. Real DGA malware varies: it may stop on success, shuffle the order, or ask only part of a daily pool of thousands. Don't decide by a single number such as "more than N NXDOMAINs means DGA"; look at **repetition of the same names, a fixed rhythm and the success among them** together.

## 7. Step 5: distinct names and length — tunnelling { #tunnel }

Now look at `10.10.7.8`'s TXT queries from step 2. DNS tunnelling (lesson 2.7) carries data in query names, so ① the **number of distinct names** under one domain grows sharply, and ② names get **longer**.

**Distinct names per domain** (treating a name's last two labels as the "domain")

```bash
jq -r '.query | split(".") | "\(.[-2:]|join("."))\t\(join("."))"' dns.log | sort -u | cut -f1 | uniq -c | sort -rn | head -6
```

`split(".")` breaks the name into labels, `.[-2:]` rejoins the last two as the "domain", and the "domain tab full name" pairs are deduplicated with `sort -u` and counted per domain.

**(Actual output)**

```text
    503 in-addr.arpa
    262 example.net
     11 example.com
      3 example.org
      2 exmaple.com
      2 corp.example
```

`in-addr.arpa` is the mail server's reverse lookups, so high is normal. But 262 under `example.net` can't be explained by the usual handful (`news`, `cdn`, `telemetry` and so on).

**[Caution] "The last two labels" is an approximation.** For top-level domains where two labels form one unit, such as `co.kr` or `co.uk`, `example.co.kr` gets grouped as `co.kr`. In real investigations, use a tool that applies the Public Suffix List to get the "registrable domain".

**Name length per host**

```bash
jq -s -r 'group_by(."id.orig_h") | map({h: .[0]."id.orig_h", avg: ((map(.query|length)|add)/length), max: (map(.query|length)|max)}) | sort_by(-.max) | .[:4][] | "\(.h)\tavg=\(.avg|floor)\tmax=\(.max)"' dns.log
jq -r 'select(."id.orig_h"=="10.10.7.8" and .qtype_name=="TXT") | [(.ts|strftime("%H:%M:%S")), .query, (.answers|tostring)] | @tsv' dns.log | head -3
```

**(Actual output)**

```text
10.10.7.8	avg=23	max=66
10.10.0.25	avg=20	max=27
10.10.1.11	avg=17	max=21
10.10.1.12	avg=17	max=21
13:20:00	jbhvgvb5izeu4lkqimwtaob3kvjukur5njvws3j3kezsaytv.0.t.example.net	["TXT 8 rlrpw7ml"]
13:20:03	mrtwk5bamrzgcztuebzg653tebitgidcovsgozluebsheylg.1.t.example.net	["TXT 8 7ak7gela"]
13:20:07	oqqhe33xomqfcmzamj2wiz3foqqgi4tbmz2ca4tpo5zsaujt.2.t.example.net	["TXT 8 cayvlwnv"]
```

`10.10.7.8` has the longest names, up to 66 characters. They look like `[48 characters].[sequence].t.example.net`, and the first label uses only a–z and 2–7, which looks like **base32**. A sequence number climbing 0, 1, 2… is the shape of **chunked data sent in order**. The TXT answers are short random strings, like acknowledgements. The 258 queries ran from 13:20:00 to 13:33:59.

I joined the first labels in sequence order and decoded them as base32.

```bash
jq -r 'select(."id.orig_h"=="10.10.7.8" and .qtype_name=="TXT") | .query | split(".") | "\(.[1])\t\(.[0])"' dns.log \
  | sort -n -u | head -43 | cut -f2 | tr -d '\n' > chunks.txt
python3 -c "import base64; s=open('chunks.txt').read().upper(); print(b''.join(base64.b32decode(c+'='*(-len(c)%8)) for c in [s[i:i+48] for i in range(0,len(s),48)])[:90])"
```

**(Actual output)**

```text
b'HOST=FIN-PC-08;USER=jkim;Q3 budget draft rows Q3 budget draft rows Q3 budget draft rows Q3'
```

Out came a PC name, a username, and what looks like a "Q3 budget draft" (invented content). The sequence numbers went from 0 to 257, but every 43rd (0, 43, 86…) carried the identical chunk again: the same data **sent six times over** (the command above used `head -43` to join only the first round). The decoded first round was 1,285 bytes. When you can decode it, you can show directly "what left"; real tunnelling tools often add encryption or compression, so it won't always decode. Then estimate the size from **volume** (distinct names × name length).

## 8. Step 6: a name's history — the C2 waking up { #name-history }

To find lesson 2.7, section 2.1's "parking" trick, check whether **a name's answer changed**. A quick way is to find names that had more than one answer during the day, one of them `127.0.0.1`.

```bash
jq -r 'select(.answers != null and (.answers | index("127.0.0.1"))) | .query' dns.log | sort | uniq -c
jq -r 'select(.query=="sync.example.org") | .answers[]' dns.log | sort | uniq -c
```

**(Actual output)**

```text
     30 sync.example.org
     19 198.51.100.7
     30 127.0.0.1
```

`sync.example.org` had two answers during the day: `127.0.0.1` and `198.51.100.7`. In time order:

```bash
jq -r 'select(.query=="sync.example.org") | [(.ts|strftime("%H:%M:%S")), ."id.orig_h", (.answers|join(",")), (.TTLs|map(tostring)|join(","))] | @tsv' dns.log | sed -n '25,34p'
```

**(Actual output)**

```text
12:00:11	10.10.2.30	127.0.0.1	1799.0
12:30:11	10.10.2.30	127.0.0.1	3600.0
13:00:12	10.10.2.30	127.0.0.1	1798.0
13:30:13	10.10.2.30	127.0.0.1	3600.0
14:00:12	10.10.2.30	127.0.0.1	1800.0
14:30:12	10.10.2.30	127.0.0.1	0.0
14:31:09	10.10.4.22	198.51.100.7	300.0
15:00:12	10.10.2.30	198.51.100.7	300.0
15:30:13	10.10.2.30	198.51.100.7	300.0
16:00:13	10.10.2.30	198.51.100.7	300.0
```

`10.10.2.30` asked for this name **every 30 minutes** (48 times a day), and from 14:31 the answer changed to `198.51.100.7` (TTL 300). That's a parked C2 waking up.

**Narrowing the change time with TTLs.** TTL 3600 means the resolver **freshly fetched** the answer; 1799, 1800 and 0 mean answers **from cache** (lesson 2.6, section 9). So:

- At 13:30:13 the resolver freshly fetched an answer that was still `127.0.0.1`.
- The 14:30:12 answer was an **old** one with 1 second left in cache, so it says nothing about whether the record had already changed by then.
- At 14:31:09 another PC (`10.10.4.22`) asked, and the freshly fetched answer was `198.51.100.7`.

So all you can say is that the record changed on the authoritative side **after 13:30:13 and before 14:31:09**. This inside vantage point can't narrow it further; you'd need captures outside the resolver, the resolver's own records, or an external passive DNS service. Also note that because of caching, `10.10.2.30` may have received the new address **up to nearly an hour** after the real change.

## 9. Step 7: scoping — from names to PCs { #scoping }

Starting from the "bad names" found so far, find **other PCs that asked for the same names**. This is what lesson 2.7, section 3.2 meant by "using DNS records to scope the infection and find newly infected hosts".

```bash
for n in owxdarkhbvi.com sync.example.org; do echo "$n:"; jq -r --arg n $n 'select(.query==$n) | ."id.orig_h"' dns.log | sort | uniq -c; done
jq -r 'select(.query|endswith(".t.example.net")) | ."id.orig_h"' dns.log | sort | uniq -c
```

**(Actual output)**

```text
owxdarkhbvi.com:
     24 10.10.4.21
      9 10.10.5.17
sync.example.org:
     48 10.10.2.30
      1 10.10.4.22
    258 10.10.7.8
```

- `10.10.5.17` also asked for the DGA's successful name, **9 times** — the same PC that stood out in step 3 with 225 NXDOMAINs.
- `10.10.4.22` asked for the woken C2 `sync.example.org` **once**, right after the change (14:31).
- Only `10.10.7.8` used the tunnelling domain.

**Search with the whole list, not just the successful name.** A DGA's successful name changes daily, so put the full list `10.10.4.21` asked at :07 into a file and find PCs that asked for any name on it.

```bash
jq -r 'select(."id.orig_h"=="10.10.4.21" and .rcode_name=="NXDOMAIN" and (.ts|strftime("%M"))=="07") | .query' dns.log | sort -u > dga24.txt
jq -r --rawfile d dga24.txt '($d | split("\n") | map(select(length>0))) as $names
  | select(.query as $q | $names | index($q)) | ."id.orig_h"' dns.log | sort | uniq -c
jq -r --rawfile d dga24.txt '($d | split("\n") | map(select(length>0))) as $names
  | select(."id.orig_h"=="10.10.5.17" and (.query as $q | $names | index($q))) | .ts|todate' dns.log | head -1
```

- `--rawfile d dga24.txt`: pass the whole file content as the string `$d`.
- `split("\n") | map(select(length>0))`: turn it into an array of lines, dropping empty ones.
- `.query as $q | $names | index($q)`: the position if this record's name is on the list (truthy), `null` if not (falsy).

**(Actual output)**

```text
    576 10.10.4.21
    216 10.10.5.17
2026-11-03T15:07:07Z
```

`10.10.5.17` started asking for the same list **at 15:07:07**. Before that (09:00–15:05) it asked only for ordinary work sites. So this PC may have been **infected around 15:05–15:07** (hypothesis: check web access, email and USB use just before then in endpoint records). Searching by the name list catches even **freshly infected PCs** that haven't yet asked for the successful name.

**Figure 9-1. What this lab found and how it connects** (four groups, top to bottom; arrows mean "asked for")

```mermaid
flowchart TD
    D1["DGA list of 24<br/>success: owxdarkhbvi.com<br/>→ 203.0.113.99"] --> P1["10.10.4.21<br/>all day, :07 every hour"]
    D1 --> P2["10.10.5.17<br/>from 15:07 (new infection?)"]
    P1 ~~~ D2["sync.example.org<br/>127.0.0.1 → 198.51.100.7<br/>(changed 13:30–14:31)"]
    D2 --> P3["10.10.2.30<br/>every 30 minutes"]
    D2 --> P4["10.10.4.22<br/>once at 14:31"]
    P3 ~~~ D3["*.t.example.net<br/>258 TXT queries, base32 data"]
    D3 --> P5["10.10.7.8<br/>13:20–13:34"]
    P5 ~~~ D4["outside resolver 192.0.2.53<br/>(bypass)"]
    D4 --> P6["10.10.9.9<br/>19:00–19:59"]
```

**How to read it:** four groups from top to bottom. The first box in each group is an odd name (or destination) found in this day; the boxes its arrows point to are the PCs that asked for it. Two arrows from one name mean the same thing happened on two PCs. There are no lines between groups: whether different names are related (the same attacker?) can't be told from this data alone.

## 10. Step 8: look-alike domains { #lookalike }

Finally, find names starting with `xn--` and decode them (lesson 2.7, section 7).

```bash
jq -r 'select(.query|startswith("xn--")) | [(.ts|todate), ."id.orig_h", .query, (.answers|join(","))] | @tsv' dns.log
python3 -c "n='xn--crp-sed.example'.encode().decode('idna'); print(n, [hex(ord(c)) for c in n[:4]])"
```

**(Actual output)**

```text
2026-11-03T10:12:04Z	10.10.1.19	xn--crp-sed.example	203.0.113.140
cоrp.example ['0x63', '0x43e', '0x72', '0x70']
```

Decoded, it's `cоrp.example`, but the second letter is **Cyrillic `о` (U+043E)**, not Latin `o` (0x6f). It's a **look-alike** that renders identically to our internal domain `corp.example` (seen in step 2's sites as `intranet.corp.example` and `portal.corp.example`). `10.10.1.19` asked once at 10:12:04 and got `203.0.113.140`. Suspect a click on a phishing link, and check mail records just before that time and the HTTP/HTTPS connections afterwards (proxy logs). Include in scoping whether other PCs asked for the same name (none did in this data).

## 11. Step 9: starting from a single IP in threat intelligence { #ip-pivot }

So far we've found the odd things in this day's DNS **on our own**. But real investigations often start from the other direction: a single lead arrives from outside.

**(Hypothetical, continued)** That evening, a threat intelligence report the security team follows lists "**`198.51.100.77`** is used for malware distribution and command and control". All you have is one IP address. Are any of our PCs connected to it? If so, since when?

**Why start with DNS?** PCs usually don't know addresses directly; they **ask for a name** and get an address back (lesson 2.6). So if that address appears in the **answer** column of the DNS records, you can work backwards: "which names pointed to that address, and who asked for those names?" Here's the order.

**Figure 11-1. Pivoting from a single IP** (top to bottom)

```mermaid
flowchart TD
    A["Threat intel IP<br/>198.51.100.77"] --> B["① Names whose answers contain that IP<br/>records with the IP in answers"]
    B --> C["② PCs that asked for those names<br/>id.orig_h"]
    C --> D["③ Period per PC<br/>first and last time, count"]
    D --> E["Interpretation · priority · evidence still needed"]
```

**What to look at:** each arrow changes the question. ① is "address → names", ② is "names → PCs", ③ is "PC → time". The key is to pass **everything** found at each stage on to the next.

It's like **a reverse phone lookup**: from one number you find "the businesses using this number", then look at the call records of everyone who rang them. The analogy breaks in two places. First, internet addresses are commonly **shared by many businesses** (shared hosting, CDNs); one address can carry hundreds of legitimate sites. Second, DNS records only capture **people who looked the number up**. Someone who knows the number by heart and dials straight away (a program using the address directly) doesn't show up here.

!!! note "Data for this step"
    This step was added later and run against two separate pcaps, **assembled by me** in Python (Scapy) to imitate 35 PCs on another floor (`10.10.3.x`, `10.10.4.x`) using the same internal resolver (`10.10.0.53`) on the same day (2026-11-03). `inside.pcap` is assumed to be captured **between clients and the resolver**, as before; `outside.pcap` **between the resolver and outside servers** (section 11.4). The resolver's caching is imitated too. **(Actual output)** came from Zeek 9.0.1 (official Docker image) and jq 1.7 on 2026-12-09. The `dns.log` from `inside.pcap` has 2,745 records.

### 11.1 ① IP → names whose answers contain it { #ip-to-names }

```bash
jq -r 'select((.answers // []) | index("198.51.100.77")) | .query' dns.log | sort | uniq -c
```

One piece at a time:

- `.answers // []`: Zeek's `answers` is an **array** that only exists when there are answers. Records with none, like NXDOMAIN, don't have the field at all. `//` is jq's "if the left side is missing or `null`, use the right side" operator, so a missing field becomes an empty array and nothing errors.
- `| index("198.51.100.77")`: finds the value's position in the array — a number (true) if present, `null` (false) if not. The same trick used to filter name lists in step 7.
- `select(…) | .query`: only the **query name** of records that pass.
- `sort | uniq -c`: how many times each name appears.

**(Actual output)**

```text
      2 files.cdn-mirror.example
     20 recipes.example.net
     85 update-check.example.org
```

**Three** names. But a question: was the answer for `files.cdn-mirror.example` really `198.51.100.77`? Let's open the records.

```bash
jq -c 'select(.query=="files.cdn-mirror.example") | {ts: (.ts|todate), src: ."id.orig_h", answers, TTLs}' dns.log
```

**(Actual output)**

```text
{"ts":"2026-11-03T13:40:55Z","src":"10.10.3.22","answers":["edge7.cdn-mirror.example","198.51.100.77"],"TTLs":[3600.0,60.0]}
{"ts":"2026-11-03T16:02:11Z","src":"10.10.4.40","answers":["edge7.cdn-mirror.example","198.51.100.77"],"TTLs":[3600.0,60.0]}
```

`answers` holds two values. The first is a **CNAME** (alias, lesson 2.6) saying "this name is really `edge7.cdn-mirror.example`"; the second is that alias's address. Zeek puts **every record** in the answer section into `answers`, **in order**. So searching with `index` also catches names that reach the address through an alias. Look only at the query name's own A record and you'd miss names like this. Note the different TTLs too: 3,600 seconds for the alias, 60 for the address — a shape that makes it easy for an attacker to **change just the address often** (the same idea as fast flux in lesson 2.7).

### 11.2 ② Names → PCs that asked for them { #names-to-hosts }

Put **every** name from ① into a file, then find the PCs that asked for them.

```bash
jq -r 'select((.answers // []) | index("198.51.100.77")) | .query' dns.log | sort -u > names.txt
jq -r --rawfile f names.txt '($f | split("\n") | map(select(length>0))) as $names
  | select(.query as $q | $names | index($q)) | [.query, ."id.orig_h"] | @tsv' dns.log | sort | uniq -c
```

- First line: same as ①, but `sort -u` keeps each name once, in `names.txt`.
- Second line: the same shape as the DGA list in step 7. Read the file into a name array `$names`, and for records whose query name is in it, output "name, source" separated by tabs.
- [Caution] This time we search by **`query`**, not `answers`. Why go back to names? To catch queries whose answer **wasn't** that IP. The same name may have pointed elsewhere at another time (the address changed), or failed. "Asked for that name" is what we care about.

**(Actual output)**

```text
      1 files.cdn-mirror.example	10.10.3.22
      1 files.cdn-mirror.example	10.10.4.40
      1 recipes.example.net	10.10.3.12
      3 recipes.example.net	10.10.3.17
      3 recipes.example.net	10.10.3.18
      1 recipes.example.net	10.10.3.23
      3 recipes.example.net	10.10.3.26
      3 recipes.example.net	10.10.3.28
      2 recipes.example.net	10.10.3.29
      3 recipes.example.net	10.10.4.32
      1 recipes.example.net	10.10.4.44
     54 update-check.example.org	10.10.3.15
     31 update-check.example.org	10.10.3.22
```

**Eleven** PCs. So are all eleven infected? We don't know yet. The next stage adds **time**.

### 11.3 ③ Period per PC { #per-host-period }

```bash
jq -s -r --rawfile f names.txt '($f | split("\n") | map(select(length>0))) as $names
  | map(select(.query as $q | $names | index($q)))
  | group_by([."id.orig_h", .query])[]
  | [.[0]."id.orig_h", .[0].query, length, (map(.ts)|min|todate), (map(.ts)|max|todate)] | @tsv' dns.log
```

- `-s`: all records as one array (section 2), needed to take minimums and maximums over groups.
- `map(select(…))`: filter with the same condition as ②.
- `group_by([."id.orig_h", .query])[]`: group by **(PC, name) pair** and emit the groups one by one. Grouping by PC alone would mix the periods of different names asked by the same PC.
- `[…] | @tsv`: for each group, PC, name, count, first time, last time.

**(Actual output, re-sorted by time)**

```text
10.10.3.28	recipes.example.net	3	2026-11-03T03:06:15Z	2026-11-03T03:52:45Z
10.10.3.17	recipes.example.net	3	2026-11-03T03:10:29Z	2026-11-03T04:16:03Z
…(7 more for recipes.example.net, all between 03:06 and 04:28)
10.10.3.15	update-check.example.org	54	2026-11-03T06:12:40Z	2026-11-03T23:52:22Z
10.10.3.22	files.cdn-mirror.example	1	2026-11-03T13:40:55Z	2026-11-03T13:40:55Z
10.10.3.22	update-check.example.org	31	2026-11-03T13:41:30Z	2026-11-03T23:41:29Z
10.10.4.40	files.cdn-mirror.example	1	2026-11-03T16:02:11Z	2026-11-03T16:02:11Z
```

Now three groups separate.

1. **`recipes.example.net`: 9 PCs, 03:06–04:28 UTC (noon to 1:30 p.m. Korea time), one to three times each.** It looks like several people browsing a recipe site at lunch. There's a good chance this name just happens to share the address (shared hosting).
2. **`update-check.example.org`: 2 PCs, all day, 54 and 31 times.** Dividing count by period gives roughly every 20 minutes (06:12–23:52 is 17 hours 40 minutes, 54 times). That's a program's rhythm, not a person's (lesson 2.4, step 4).
3. **`files.cdn-mirror.example`: 2 PCs, once each.** But `10.10.3.22` asked for it at 13:40:55 and, **35 seconds later** from 13:41:30, began asking for `update-check.example.org` every 20 minutes. `10.10.4.40` asked once at 16:02:11 and **never** asked for `update-check` afterwards.

**Interpretation:** ① The observed facts are the table above. ② Supported hypothesis: on `10.10.3.15` and `10.10.3.22`, a program checks in with `update-check.example.org` every 20 minutes. On `10.10.3.22` it started right after something was fetched via `files.cdn-mirror.example` at 13:40:55, which may be **the infection vector**. `10.10.3.15` starts at 06:12, so it may predate this day's data (there's no `files.cdn-mirror.example` before 06:12, so either a different vector or the previous day). ③ Conclusions that need more evidence: `10.10.4.40` asked for the same distribution name but the check-in program never started. It may have downloaded without running, been blocked, or started after this day ended. **It may be a PC that isn't infected yet, which makes it high priority.** Check the file it downloaded around 16:02 on the endpoint first.

And the nine `recipes.example.net` PCs aren't called infected on this data alone. [Caution] **A single IP** from threat intelligence drags in the legitimate names sharing that address, all the more so with shared hosting or a CDN. Check which names sit on that address (passive DNS, the hosting provider), for what period the report considers the address malicious (addresses change hands), and whether those nine PCs did anything else unusual after asking for the name.

### 11.4 When the collection point is outside the resolver: what the cache hides { #upstream-view }

Now look at the same day from **outside the resolver**. In some organisations, DNS records exist only outside the resolver (a firewall, a sensor on the ISP side, an outside resolver's logs). Run the same pivot on the `dns.log` from `outside.pcap`.

```bash
jq -r 'select((.answers // []) | index("198.51.100.77")) | [.query, ."id.orig_h"] | @tsv' dns.log | sort | uniq -c
```

**(Actual output)**

```text
      2 files.cdn-mirror.example	10.10.0.53
      2 recipes.example.net	10.10.0.53
     85 update-check.example.org	10.10.0.53
```

Two things changed. Let's ask about each.

**First, why is every source `10.10.0.53`?** From outside, the one sending queries is the **resolver**, not the PC — the resolver asks on the PCs' behalf. So stage ② (names → PCs) is **impossible from this record alone**. You need the resolver's own query log (which client asked for what).

**Second, why did `recipes.example.net` drop from 20 to 2?** The inside records, in time order, give the answer.

```bash
jq -r 'select(.query=="recipes.example.net") | [(.ts|todate), ."id.orig_h", (.TTLs|tostring)] | @tsv' dns.log
```

**(Actual output, inside `dns.log`, first five lines)**

```text
2026-11-03T03:06:15Z	10.10.3.28	[3600.0]
2026-11-03T03:10:29Z	10.10.3.17	[3346.0]
2026-11-03T03:11:37Z	10.10.3.23	[3277.0]
2026-11-03T03:18:21Z	10.10.3.18	[2873.0]
2026-11-03T03:24:54Z	10.10.4.32	[2480.0]
```

On the first query (03:06:15), the resolver asked outside, got an answer with a 3,600-second TTL and put it in its **cache**. For the next hour, other PCs' queries are answered straight from cache — which is why the TTLs **count down**: 3346, 3277, 2873… Nothing goes outside. The two queries left in the outside record are 03:06:15 (the first) and 04:16:03 (asking again after the cache expired). It's like one student asking the teacher and writing the answer on the whiteboard: classmates read the board instead of visiting the staffroom. From the staffroom, it looks like "one student from that class asked".

**So why does `update-check.example.org` stay at 85?** Its TTL is 300 seconds (five minutes), but the PCs asked every 20 minutes. Each time, the cache had already expired, so **every** query went outside. In other words, how much the cache hides depends on the relationship between "how often it's asked" and "how long the TTL is". If the asking interval is longer than the TTL, everything shows outside; if shorter, you see one query per TTL. This is related to why attackers often keep TTLs short: they can change addresses quickly, and clients ask afresh every time.

**What it means for an investigation:** matching a threat intel IP against records outside the resolver tells you ① **"our organisation asked for that name", with first and last times** (to the precision of cache expiry), but not ② **which PCs, how many, or how often**. The more popular the name, the less you see outside. So don't conclude "only two queries outside, nothing to worry about" — inside, nine PCs asked 20 times. If you have both vantage points, use the outside record for timing and the inside record or resolver log to find the PCs.

**The observation limits of this pivot:**

- **Traffic that uses the address directly** never touches DNS. If the IP is hard-coded in a program, this pivot finds nothing. Always search connection records (Zeek `conn.log`, firewall, NetFlow) for the same IP too (lesson 2.14, step 3).
- Names resolved via **encrypted DNS** (DoH/DoT, lesson 2.7, section 6) or the `hosts` file are invisible too.
- Queries **outside the evidence window** obviously aren't there. If the infection began before the data (like `10.10.3.15`), request earlier records (lesson 2.4, section 7.1).
- A DNS answer is the address **at that time**. Check that query times overlap the period the report says the address was malicious.

### 11.5 The other way round: when the resolver asks more than the PCs you can see { #resolver-surplus }

Section 11.4 was about names looking **rarer** outside because of the cache. The opposite case happens too. Suppose the inside sensor covers only part of the office (another floor, the wireless network or VPN users don't pass it), but you also have the record outside the resolver, or the resolver's own log. If **the resolver asks upstream more often than the queries of the PCs you can see would explain**, some PC the sensor can't see is asking for that name.

`update-check.example.org` is a good name to test this on. Its query interval (20 minutes) is longer than its TTL (300 seconds), so, as section 11.4 showed, each query inside led to exactly one query outside (85 inside, 85 outside). For a name the cache doesn't merge like this, you can line up the two records hour by hour and compare counts.

```bash
for f in inside/dns.log outside/dns.log; do
  echo "== $f"
  jq -r 'select(.query=="update-check.example.org") | .ts | strftime("%H")' "$f" | sort | uniq -c
done
```

- `strftime("%H")`: keeps only the hour (UTC) of each query, so you count queries per hour.
- Run the same command on both locations' `dns.log` and compare the lines for the same hour.

**(Hypothetical example, not this lab's data)** If one hour shows 6 inside and 9 outside, 3 queries came from clients the inside sensor didn't see. And if the last visible PC stopped asking at 23:52 inside, but outside the same name keeps being asked every 20 minutes into the next day, **some PC somewhere is still asking**. To confirm, find the real client addresses in the resolver's own query log (the analytic log on a Windows DNS server, lesson 2.7).

Keep in mind when this comparison works, and its traps.

- **It's hard to use on names the cache merges.** If a name is asked more often than its TTL, the outside count is far lower than the inside count anyway (like `recipes.example.net` in section 11.4), so a "surplus" is hard to measure. Compare instead **the first query after each cache expiry**: if an upstream query went out at a time when no visible PC asked, it's the same signal.
- **Resolvers also ask on their own.** Refreshing a record just before it expires (prefetch), DNSSEC validation queries and forwarder settings can all make the resolver query upstream with no PC behind it. If the surplus queries sit regularly just before TTL expiry, suspect this first and check the resolver's configuration.
- **Both records need the same time base.** Clock skew or a time zone mismatch will throw off an hour-by-hour comparison (lesson 2.14, step 2).

**What this means for investigations:** don't assume the sensor sees every PC. If you have even one record from the resolver's side, simply counting whether anything is left over that the visible PCs' queries can't explain gives you a lead on **infected PCs outside the sensor's view**.

## 12. Writing it up { #report }

- **Observations (facts):**
    - On 2026-11-03, this collection point (in front of the internal resolver) saw 47,162 DNS query/response records.
    - All day, at **:07 every hour**, `10.10.4.21` asked in turn for 24 random-looking `.com` names; only `owxdarkhbvi.com` succeeded each time, answering `203.0.113.99` (576 NXDOMAINs).
    - **From 15:07:07**, `10.10.5.17` began asking for the same list on the same rhythm (216 NXDOMAINs, 9 successes).
    - `10.10.2.30` asked for `sync.example.org` every 30 minutes. Answers were `127.0.0.1` up to the one freshly fetched at 13:30:13, and `198.51.100.7` (TTL 300) from the one freshly fetched at 14:31:09. `10.10.4.22` also asked once at 14:31:09 and got the new address.
    - From 13:20:00 to 13:33:59, `10.10.7.8` sent 258 TXT queries to `*.t.example.net`. Joining the first labels in sequence and decoding as base32 yields a PC name, a username and what looks like document content.
    - From 19:00 to 19:59, `10.10.9.9` asked `192.0.2.53`, not the internal resolver, directly, 40 times.
    - At 10:12:04, `10.10.1.19` asked for `xn--crp-sed.example` (Cyrillic `о`), resembling the internal domain, and got `203.0.113.140`.
    - (Step 9, separate pcaps) The threat intel address `198.51.100.77` appeared in answers for three names: `update-check.example.org` (A, TTL 300), `files.cdn-mirror.example` (via CNAME `edge7.cdn-mirror.example`, address TTL 60) and `recipes.example.net` (A, TTL 3600). `10.10.3.15` asked for `update-check.example.org` 54 times from 06:12:40 to 23:52:22; `10.10.3.22` asked for it 31 times from 35 seconds after asking for `files.cdn-mirror.example` at 13:40:55 until 23:41:29. `10.10.4.40` asked only for `files.cdn-mirror.example`, once, at 16:02:11. Nine PCs asked for `recipes.example.net` one to three times each between 03:06 and 04:28.
    - (Step 9) In the record outside the resolver, every source was the resolver (`10.10.0.53`); `recipes.example.net` fell from 20 queries inside to 2 outside, while `update-check.example.org` stayed at 85.
- **Interpretation (hypotheses):**
    - `10.10.4.21` and `10.10.5.17` are infected with **the same DGA-based malware**, and the day's C2 is `203.0.113.99`. `10.10.5.17` may have been newly infected around 15:05–15:07.
    - `sync.example.org` is a C2 normally parked on `127.0.0.1`, woken between about 1:30 and 2:30 p.m. `10.10.2.30` and `10.10.4.22` may carry its implant.
    - Data left `10.10.7.8` through DNS tunnelling.
    - Whether these activities are one attack or separate events is not yet known.
    - (Step 9) A program checking in every 20 minutes runs on `10.10.3.15` and `10.10.3.22`. `10.10.3.22`'s infection vector may be `files.cdn-mirror.example` at 13:40:55. `10.10.4.40` asked for the same distribution name but may not have run it yet. `recipes.example.net` is most likely a legitimate site sharing the address.
- **Evidence still needed:**
    - Connections to `203.0.113.99`, `198.51.100.7` and `203.0.113.140` in firewall, NetFlow and proxy records (which PCs, when, how much).
    - Endpoint records on those PCs: the querying processes (Sysmon 22), `10.10.5.17`'s activity around 15:05, `10.10.1.19`'s mail around 10:12.
    - Records outside the resolver or external passive DNS (the exact time `sync.example.org` changed; its history on other days).
    - pcaps from other days (when the DGA and the 30-minute rhythm began).
    - The user and configuration of `10.10.9.9` (why it bypassed the resolver).
    - (Step 9) Connection records to `198.51.100.77` (including traffic using the address directly), the file `10.10.4.40` downloaded around 16:02, passive DNS for the address and the malicious period the threat intel gives, and `10.10.3.15`'s records from the previous day.
- **Observation limits:**
    - One day, DNS at this collection point only. Encrypted DNS such as DoH (lesson 2.7, section 6) isn't visible.
    - Caching can make PCs receive answers later than the real change, and queries the resolver answered from cache never go outside.
    - "Domain" grouping approximated by the last two labels.
    - A pivot from an IP only catches traffic that asked for a name. Records outside the resolver can't identify the PC, and caching reduces the counts.
    - This data was assembled for practice.

## 13. Summary { #summary }

- I summarised a day of `dns.log` with jq **by resolver, host, type and response code** to draw the segment's normal, building a per-host table in one go with `-s` and `group_by`.
- I set aside everyday noise first: the mail server's PTRs and their NXDOMAINs, human typos, and browsers' three random single-word names at start-up.
- Found directly: resolver bypass (`10.10.9.9`), a DGA (:07 every hour, one success in 24, `10.10.4.21`), a new infection by the same DGA (`10.10.5.17`, from 15:07), TXT tunnelling (`10.10.7.8`, decoded from base32), a parked C2 waking up (`sync.example.org`, changed between 13:30 and 14:31), and a look-alike domain (`10.10.1.19`, Cyrillic `о`).
- Scoping works **backwards from names (or name lists) to PCs**, and searching by the whole list catches even freshly infected PCs.
- TTLs separate fresh answers (original value) from cached ones (counted down), which lets you state the **window** in which a record changed.
- From a single threat intel IP, I pivoted **answer → name → PC → period**. `answers` includes CNAMEs, so names reached via an alias were caught too, and periods grouped by (PC, name) separated infected PCs, a likely infection vector, a PC that may not have run anything yet, and shared-hosting noise.
- Outside the resolver, every source appears as the resolver, and names asked more often than their TTL showed up only once per TTL because of caching (20 → 2). Names asked less often than their TTL showed up in full.
- Conversely, if the resolver queries upstream more often than the visible PCs' queries explain, or keeps going after they stop, there are **PCs the sensor can't see**. It's easiest to compare on names the cache doesn't merge (interval > TTL), after filtering out the resolver's own queries (prefetch and the like).
- Results were written up as facts, hypotheses, evidence needed and limits.

## Review questions { #review }

**Question 1. (Basics)** In step 3, `10.10.0.25` had many NXDOMAINs (429). Why didn't we suspect a DGA? Under what conditions should we?

??? success "Answer and explanation"
    In step 2, `10.10.0.25` had the **mail server shape** (PTR, MX and TXT only), and all its NXDOMAINs came from PTRs (addresses without reverse records). Missing reverse records are common, so a mail server's PTR failures are usually normal. Conditions that should raise suspicion, for example: ① the mail server asking in bulk for random-looking names via **A queries**; ② its NXDOMAIN ratio rising well above its own normal (about 20% of PTRs in this data); ③ it repeatedly asking a particular domain for TXT or NULL records it doesn't usually request. Compare against "that host's normal".

**Question 2. (Changed conditions)** If this sensor had sat **outside the resolver (on the Internet side)** instead of in front of it, which of this lab's results would change or become impossible?

??? success "Answer and explanation"
    ① **You couldn't identify PCs.** Outside, every query comes from the resolver (lesson 2.6, section 7.2), so conclusions such as "`10.10.4.21` and `10.10.5.17`" or "`10.10.7.8`" would be impossible. ② **Caching reduces counts.** The DGA's successful name has TTL 300, so it only goes outside when the cache expires, and two PCs asking may look like one lookup. ③ With QNAME minimisation, root and TLD servers see only part of the names. ④ Conversely, the **resolver bypass** (`10.10.9.9` → `192.0.2.53`) is visible to an outside sensor too, and stands out even more because the source is an internal PC rather than the resolver. ⑤ For `sync.example.org`'s change time, the resolver's fresh lookups (13:30, 14:31) leave outside packets, so you could still state the same window.

**Question 3. (Common misconception)** "Step 5 found 262 distinct names under `example.net`, so block all of `example.net`." What's the problem?

??? success "Answer and explanation"
    `example.net` also covers names this segment uses legitimately (`news.example.net`, `cdn.example.net`, `telemetry.example.net` and others). The rise in distinct names came from **`t.example.net`** beneath it; blocking the whole domain would cut off work sites too. And "the last two labels" is an approximation that may not match the real registrable domain. Respond by ① narrowing to `t.example.net` (or the real registrable domain), ② sinkholing that zone at the resolver, and ③ finding other PCs that asked for it. In a real case where a tunnelling zone sits under a big service's domain like `example.net`, also check whether that service's free hosting or dynamic DNS was abused.

**Question 4. (Interpretation)** In step 6, the answer `10.10.2.30` received at 14:30:12 was `127.0.0.1` with TTL `0.0`. What can and can't you tell from that line?

??? success "Answer and explanation"
    **Can:** with TTL 0, it's an old answer **from the resolver's cache**, about to expire (within a second). That cache entry was freshly fetched at 13:30:13 (TTL 3600 then). **Can't:** whether the authoritative record had already changed by 14:30:12, because the resolver answered from cache without asking outside. So the change can only be placed "after 13:30:13 and before 14:31:09 (when the new answer first appeared)". The interpretation should also account for this PC possibly getting the new address later than the real change (up to about an hour).

**Question 5. (Application)** You estimated `10.10.5.17`'s infection at "around 15:05–15:07". What would you look at to confirm or refute that?

??? success "Answer and explanation"
    ① **Endpoint records**: process creation between 15:00 and 15:07 (new executables, scripts), new files in the downloads folder, mail attachments opened, USB connections, and the **process** that made the first DGA query at 15:07:07 (Sysmon 22). ② **Network records**: the PC's HTTP/HTTPS connections around 15:05 (proxy logs, downloads in Zeek's `http.log` and `files.log`) and the hashes of files received. ③ **Possible refutation**: the malware may have been present already and **first started at 15:07** (PC boot time, a scheduled task, user logon). The PC was on, since its DNS activity began at 09:00, but the malware may have started on another condition (user action, a delay). So state the fact as "**the time DGA activity began**", not "the infection time", and fix the infection time from endpoint evidence.

**Question 6. (Common misconception)** "The amount tunnelled out is 258 TXT queries × name length (about 66 bytes) ≈ 17 KB." Explain the problem with this estimate using this lab's results.

??? success "Answer and explanation"
    ① Not the whole name is data: the data is the first label (48 characters); `.[sequence].t.example.net` is framing. ② base32 turns 5 bytes into 8 characters, so 48 characters are **30 bytes** originally. ③ In step 5, the sequence ran 0–257, but **the content repeated every 43 chunks** (six times). Since the same data was resent, the unique amount is 43 chunks × up to 30 bytes; decoded, it was **1,285 bytes (about 1.3 KB)**. "258 × 66" overstates it more than tenfold. Conversely, if the data was compressed, the original document could be larger. When estimating volume, account for encoding, framing and repetition, and decode to confirm when you can.

**Question 7. (Interpretation)** In step 2, `10.10.4.21` made more A queries than other PCs, but similar numbers of AAAA and HTTPS. How does this support the DGA hypothesis, and why isn't it enough on its own?

??? success "Answer and explanation"
    Human web use has browsers asking for A, AAAA and HTTPS **together**, so all three rise similarly. A rising on its own signals **another program asking only for A**, which turned out to be the DGA queries in step 4 (all A: 24 × 24 hours = 576). But that alone isn't enough: many legitimate programs ask only for A (update checks, time sync, mail clients), and it could be a heavy user. Only together with **NXDOMAINs, the names' shape, the rhythm and the single success** does it become a hypothesis.

**Question 8. (Application)** To monitor for this lab's findings automatically the next day, what rules (or queries) would you create? Propose at least three, with their false-positive risks.

??? success "Answer and explanation"
    For example: ① **List monitoring**: sinkhole today's DGA list (or tomorrow's, if you've recovered the algorithm), `sync.example.org`, `t.example.net` and `xn--crp-sed.example` at the resolver, and alert on PCs that ask. Few false positives, but DGA names change daily, so the list needs updating. ② **NXDOMAIN rate**: alert when a user PC gets 20 or more NXDOMAINs in an hour. False positives: typo-prone users, misconfigured programs, browser detection queries (exclude dotless names). ③ **TXT/NULL from user PCs**: alert when a non-mail host asks for TXT, or when one domain gets 50+ distinct names in an hour. False positives: some security products and cloud services fetch configuration via TXT; long CDN names. ④ **Resolver bypass**: port 53/853 queries whose `id.resp_h` isn't an internal resolver. False positives: approved exceptions, test equipment. ⑤ **Outside names answered with `127.0.0.1` or private addresses changing**: alert when an answer moves from loopback to a public address. False positives: some blocking services and ad-block lists. Give every rule **a baseline and an exception list**, and tune them regularly.

**Question 9. (Reading commands)** What happens if you drop `.answers // []` from section 11.1's query and write `select(.answers | index("198.51.100.77"))`? And why search `answers` first rather than `.query`?

??? success "Answer and explanation"
    Records without answers, like NXDOMAIN, have no `answers` field, so `.answers` is `null`; in jq 1.7, `null | index(…)` returns `null`, so the record silently drops out. The result looks the same, but with a different jq version or another function (`contains`, say) a `null` can stop with an error. Spelling out "empty array if missing" with `// []` makes the intent clear and is less version-sensitive. We search `answers` first because what we know is **the address**; we don't yet know any query names. And `answers` holds every record in a CNAME chain, so names that reach the address **via an alias**, like `files.cdn-mirror.example`, are caught too.

**Question 10. (Common misconception)** "Every PC that asked for a name resolving to the threat intel IP is infected." Refute this with this lab's results.

??? success "Answer and explanation"
    Eleven PCs were linked to `198.51.100.77`, but nine of them had looked at `recipes.example.net` one to three times at lunch. That's most likely **shared hosting**, with several sites on one address, and there was no program rhythm. Only the two PCs asking for `update-check.example.org` every 20 minutes showed a rhythm. And a PC like `10.10.4.40`, which asked for the distribution name once with no rhythm afterwards, should be handled as **"exposed"** (received something, execution unknown) rather than "infected". One address is a starting point, not a conclusion; separate PCs by period and behaviour. Also check for what period the threat intel considers the address malicious.

**Question 11. (Changed conditions)** In section 11.4, if `update-check.example.org` had a TTL of **3,600 seconds** instead of 300, roughly how many times would it appear in the record outside the resolver? What might you misjudge as a result?

??? success "Answer and explanation"
    Even with two PCs asking every 20 minutes, the resolver would only ask outside once an hour, so over roughly 18 hours from 06:12 to 23:52 it would appear **about 18 times** (versus 85 inside). And when the second PC starts asking at 13:41, the outside rhythm **doesn't change at all**, because the cache merges both PCs' queries into one. From the outside record alone you'd read "one PC, hourly" and miss the second infection (13:41). You need the inside record or the resolver's query log to know how many PCs and when a new infection started.

**Question 12. (Interpretation)** In the inside sensor's record, the last PC to ask for `update-check.example.org` stopped at 23:52. But in the record outside the resolver, queries for the same name continue every 20 minutes until 02:00 the next day. What do you suspect, and how do you confirm it?

??? success "Answer and explanation"
    This name's query interval (20 minutes) is longer than its TTL (300 seconds), so each client query leads to one upstream query (section 11.4). The upstream queries after 23:52 therefore most likely mean **a client the inside sensor can't see** is still asking every 20 minutes (section 11.5), and the unchanged 20-minute rhythm suggests the same malware. To confirm: ① find the real client address at those times in the resolver's own query log; ② check whether that address lies outside the sensor's segment (another floor, wireless, VPN, etc.); ③ rule out the resolver asking on its own (prefetch just before expiry and the like) from its configuration and rhythm — prefetch would sit just before TTL expiry, not on a 20-minute beat. Assume the sensor's view equals the scope of infection and you'll miss PCs like this.

## References { #references }

- Tools used in this environment: Zeek 9.0.1 (official Docker image `zeek/zeek`), jq 1.7, GNU coreutils, Python 3.13 and dnspython 2.9.2 (assembling the lab pcap; decoding base32 and Punycode). Results obtained on 2026-11-05.
- Lab pcap `office-dns.pcap`: assembled by me, SHA-256 `9519a551b4fb32efb03b45894076df3b8ee97a28fce1cf943cda0821d047f2d0`, 94,324 packets.
- Step 9: Zeek 9.0.1 (official Docker image), jq 1.7, Python 3 with Scapy 2.8 (assembling the pcaps and imitating the resolver cache). Results obtained on 2026-12-09. First 16 hex digits of SHA-256: `inside.pcap` 38a51f4a07427289, `outside.pcap` afe12bf21775db5f.
- jq, [manual](https://jqlang.github.io/jq/manual/) (`-s`, `group_by`, `--arg`, `--rawfile`, `strftime`, `@tsv`, `index`, the alternative operator `//`).
- Zeek, [dns.log documentation](https://docs.zeek.org/en/master/logs/dns.html).
- Mozilla, [Public Suffix List](https://publicsuffix.org/) (for finding the "registrable domain").
- This lab builds on lesson 2.6 (vantage points, caching and TTLs, type ratios), lesson 2.7 (DGAs, tunnelling, parked C2, Punycode) and lesson 2.8 (Zeek, jq).

!!! note "About this page"
    A personal study note, rewritten in my own words from several learning resources. The lab data and scenario are my own, and the scenarios are hypothetical.
