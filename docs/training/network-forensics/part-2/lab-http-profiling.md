---
title: "2.4 — Lab Guide: HTTP Profiling"
tags:
  - training
  - network-forensics
  - http
  - tshark
---

# 2.4 — Lab Guide: HTTP Profiling { #lab-http-profiling }

!!! abstract "Scope of this lesson"
    - **Evidence collection**: what to take from the proxy (configuration, logs, cache), and building a combined log from pcap when User-Agent and URL are logged separately
    - Strategies for collecting useful HTTP artifacts: which fields, grouped by what
    - Finding **what stands out (outliers)**: the User-Agent inventory, header counts, hours of activity
    - Forming hypotheses about **human versus program**: regularity of intervals, working hours, sub-resource requests, the typing rhythm of search autocomplete
    - **Seeing beyond the evidence with advertising cookies**: finding a first visit seven months earlier in one day of pcap, deciding whether to request earlier data, and extracting a downloaded file to test a hypothesis by hash
    - Writing results up as facts, hypotheses and evidence still needed

!!! note "Lab environment and notation"
    **(Actual output)** was produced with this environment's tshark 4.2.2 and GNU awk. The lab pcap `day.pcap` was assembled in Python to imitate **one day (2026-11-02, UTC)** of HTTP on an office segment (9,162 packets, private and documentation addresses and example domains only). It mixes human web use, a legitimate updater and a deliberately hidden automated channel. Being assembled, it shows a **simplified** version of human behaviour; real traffic is much messier. Sections 2.2, 6.1 and 7.1–7.2 were added later and run against a second pcap, `extra.pcap` (see the note in section 2.2).

## 1. When you must find "what's odd on this segment" with no leads { #why-profiling }

**(Hypothetical)** The day after lesson 1.11's "something seems off in the research lab" case. The capture box in front of the research segment holds a day of pcap, and there are proxy logs. But the proxy logs are in lesson 1.3's default format, with no User-Agent, only URLs and sizes. That's common in real investigations: **the data formats available are not always ideal**. This time the pcap, with headers, is more flexible, so we build the profile from it.

**Profiling** means summarising "what **normally** travels on this segment" so you can find **what deviates** from it. Think of a door guard who knows the faces and arrival times of the staff, and so can spot a stranger or someone coming in at dawn. Where the analogy differs: we know **even faces (User-Agents) can be forged** (lesson 2.1). So we look not at one face but also at gait (header combinations), hours of movement (time of day) and rhythm of steps (intervals).

## 2. How this lab is organised { #how-to-use }

**Objectives**

1. Form strategies for collecting useful HTTP artifacts (which fields, grouped by what).
2. Identify outliers that warrant further investigation.
3. Form hypotheses separating human activity from program activity.
4. Use advertising cookies to see beyond the period of the evidence you have.

**Preparation**

- tshark, awk, `sort`, `uniq`, `date`
- The lab pcap `day.pcap`. There's no starting lead, only "the research segment seems odd".

Record a hash first, as soon as you receive it.

```bash
sha256sum day.pcap
capinfos -c -a -e day.pcap
```

**(Actual output)**

```text
2cc699cf6bd7d49b69f8dd12b8589cbe052fc65255efcca74ebb69c58fc03bf6  day.pcap
Number of packets:   9162
First packet time:   2026-11-02 00:02:17.000000
Last packet time:    2026-11-02 23:55:02.382120
```

A full day. Note first that there are packets **from just after midnight to just before midnight**. If HTTP is moving on an office segment in the small hours, who (or what) is sending it?

!!! info "[Supplement] Before you start: see what's in it (`tshark -z io,phs`, checked 2026-12-14)"
    A pcap you've just received isn't guaranteed to hold only HTTP. Before step 1, a quick look at the **protocol hierarchy statistics** shows what's in the file and how much of each, so you spot things early that you might otherwise miss.

    ```bash
    tshark -n -r day.pcap -q -z io,phs
    ```

    - `-q`: don't print a line per packet, just the statistics.
    - `-z io,phs`: count frames and bytes per layer. Add a filter, as in `-z io,phs,"ip.addr == 10.10.6.14"`, to count only that slice.

    I couldn't regenerate the `day.pcap` result when writing this box, so I'll show how to read it with a small separately built pcap (`phs-demo.pcap`, 148 packets). In it, one PC (`10.10.6.14`) mixes DNS lookups, HTTP on port 80, TLS on 443, HTTP on the unusual port 4444, an unnamed binary protocol on 7443, and NTP.

    **(Actual output, `phs-demo.pcap`)**

    ```text
    ===================================================================
    Protocol Hierarchy Statistics
    Filter: 

    eth                                      frames:148 bytes:10750
      ip                                     frames:148 bytes:10750
        udp                                  frames:20 bytes:1728
          dns                                frames:18 bytes:1548
          ntp                                frames:2 bytes:180
        tcp                                  frames:128 bytes:9022
          http                               frames:20 bytes:2638
            data-text-lines                  frames:10 bytes:1330
          tls                                frames:6 bytes:636
          data                               frames:6 bytes:564
    ===================================================================
    ```

    How to read it:

    - **Indentation is the layering.** Each line counts "frames containing that protocol", so a parent is bigger than the sum of its children. Of the 128 `tcp` frames only 32 appear in child lines; the other 96 are TCP frames with **no payload**, such as SYN, ACK and FIN.
    - **Nothing sits under `tls`.** Without the keys, the HTTP inside isn't visible (lesson 2.3, section 8.2). If a segment is mostly HTTPS, that's how much of it this lab's tshark analysis can't see.
    - **`data` is payload Wireshark couldn't name.** Home-grown protocols on non-standard ports and encrypted C2 end up here. On a quick pass, it's the first line worth opening.
    - **Ports aren't shown.** The HTTP on 4444 is lumped into `http` with port 80. tshark 4.2.2 has a **heuristic that recognises HTTP by content, not just port** (`http_tcp`), on by default, so HTTP on an unusual port was still counted as `http`. So don't read "nothing odd in `data`" as "no odd ports". Check ports separately:

    ```bash
    tshark -n -r phs-demo.pcap -Y 'http.request' -T fields -e ip.dst -e tcp.dstport | sort | uniq -c
    tshark -n -r phs-demo.pcap -Y 'data' -T fields -e ip.src -e ip.dst -e tcp.dstport | sort | uniq -c
    ```

    **(Actual output)**

    ```text
          4 192.0.2.77	4444
          6 198.51.100.20	80

          3 10.10.6.14	203.0.113.99	7443
          1 203.0.113.99	10.10.6.14	55000
          1 203.0.113.99	10.10.6.14	55001
          1 203.0.113.99	10.10.6.14	55002
    ```

    Four HTTP requests went **straight to an IP address on port 4444** with no name, and the unnamed binary traffic went back and forth with port 7443 on `203.0.113.99`. Both are worth noting down before you start steps 1 to 5. Think of the protocol hierarchy as a table of contents that tells you **where to look first**, not a verdict.

```mermaid
flowchart TD
    Z["Step 0 · Evidence collection<br/>config · logs · cache, combined log"] --> A
    A["User-Agent inventory<br/>faces"] --> B["Header counts<br/>gait"]
    B --> C["Hours of activity<br/>when they move"]
    C --> D["Intervals<br/>rhythm of steps"]
    D --> E["Cookies<br/>the past"]
    E --> F["Facts · hypotheses · evidence needed"]
```

**How to read it:** top to bottom, the order of this lab. Each step looks again, from another angle, at what the previous steps didn't filter out.

### 2.1 Step 0: collect the evidence first { #evidence-collection }

Before any analysis, a question. In this case, is a single log file **all you need to take from the proxy server**?

No. A proxy holds three things, and each needs collecting separately. Think of the proxy as a building's **front desk**: there's the visitor book (logs), the cloakroom of items left behind (cache), and the desk procedures that say "what goes in the visitor book, and in what layout" (configuration). Take only the book and you don't know what the columns mean; take only the procedures and you have no actual visits. Where the analogy breaks: a handwritten visitor book shows alterations, but a log file can be changed quietly (lesson 2.12). So hash it as soon as you receive it.

| What to take | Squid example | Why it matters |
| --- | --- | --- |
| **Configuration** | `squid.conf` and any files pulled in with `include` | Log format (`logformat`, `access_log`), whether logs are split across files, cache location (`cache_dir`), whether the cache is on disk (lesson 1.2; lesson 1.3, section 5) |
| **Logs** | `access.log` plus rotated older files (`.1`, `.gz`), `cache.log`, and `store.log` if enabled | The request records. Rotated files extend your evidence window. `cache.log` records restarts and errors |
| **Cache** | The whole `cache_dir` tree (all of them, if there are several lines) | Response bodies may survive there (lesson 1.5). A memory-only cache vanishes on restart, so decide before the server goes down |
| **Context** | The server's time zone and clock status (NTP), log rotation settings | Interpreting timestamps, and "how far back do records go?" |

This case shows exactly why you read the configuration first. This proxy's `access.log` uses lesson 1.3's default format (`squid`), so there's no User-Agent. But suppose the configuration turns out to contain these lines (hypothetical):

```text
access_log daemon:/var/log/squid/access.log squid
access_log daemon:/var/log/squid/useragent.log useragent
```

- First line: write each request to `access.log` in the default format.
- Second line: write **the same requests** **separately** to `useragent.log` in Squid's predefined `useragent` format (source address, time, User-Agent) (lesson 1.3, section 5).

So the User-Agent was there — just in **a different file**. Without reading the configuration, you'd never have collected `useragent.log`.

Can't you just stitch the two files together by time and source address, then? You can, but it's risky. The two files share **no common key** tying a line to a specific request. When one PC sends several requests in the same second (browsers send dozens per page), you can't tell which User-Agent belongs to which URL. The case you most want to get right — **another program sending from the same PC as the browser**, like `cdn-sync.example` in this lab — is exactly where it's most likely to go wrong.

### 2.2 Building a combined log from pcap { #combined-log }

**Goal:** if you have pcap from the same segment, build a combined log in which each request's URL, response code, size and User-Agent sit **on one line**.

**Why it matters:** inside a pcap, request and response travel over the same TCP connection, so tshark pairs them exactly. Instead of guessing by time, you use **the pairing the protocol guarantees**. Write the result as one line resembling Squid's `combined` format and other log tools can handle it as is.

!!! note "Data for this section and sections 6.1, 7.1 and 7.2"
    These four sections were added later, so they were run against **a second pcap, `extra.pcap`** (262 packets, assembled by me), imitating the same segment on the same day. The **(actual output)** came from tshark 4.2.2 and GNU awk on 2026-12-09.

**Approach:** run tshark twice to build a request list and a response list, then join them on frame number.

```bash
tshark -n -r extra.pcap -Y http.response -T fields \
  -e frame.number -e http.response.code -e http.content_length > resp.tsv

tshark -2 -n -r extra.pcap -Y http.request -T fields -E separator=/t \
  -e frame.time_epoch -e ip.src -e http.request.method -e http.request.full_uri \
  -e http.referer -e http.user_agent -e http.response_in > req.tsv
```

- First command: for each response packet, **its own frame number**, status code and body length.
- Second command: for each request packet, time, source, method, full URL, Referer, User-Agent, and **`http.response_in`** (the frame number holding this request's response).
- **`-2`**: **two-pass analysis**, reading the file twice. When a request packet is read, its response is still further on, so in a single pass `http.response_in` **comes out empty**. My first run without `-2` left this column entirely blank (actual output). The response side's `http.request_in` (pointing back to an earlier request), by contrast, was filled in on a single pass.

Now join them with awk.

```bash
awk -F'\t' 'NR==FNR {code[$1]=$2; len[$1]=$3; next}
  {r=$7; printf "%s %s \"%s %s\" %s %s \"%s\" \"%s\"\n",
     strftime("%Y-%m-%dT%H:%M:%S",$1,1), $2, $3, $4,
     (r in code ? code[r] : "-"), (r in len ? len[r] : "-"),
     ($5=="" ? "-" : $5), $6}' resp.tsv req.tsv > combined.log
```

- `NR==FNR {…; next}`: while reading the first file (`resp.tsv`), just remember code and length keyed by frame number and move on. A common awk idiom for joining two files.
- `r=$7`: in the second file, use the seventh column (response frame number) as the key.
- `strftime(…,$1,1)`: times in UTC (same reason as step 3).
- `(r in code ? … : "-")`: a request with no response (capture cut off, or the server never answered) gets `-`. Using `-` instead of an empty field keeps every line the same width.

**(Actual output)** 37 requests, 37 responses; three of the lines:

```text
2026-11-02T02:00:00 10.10.8.20 "GET http://search.example/complete?q=g&client=web" 200 24 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36"
2026-11-02T10:12:10 10.10.6.14 "GET http://search.example/search?q=rival+salary" 200 33 "http://search.example/" "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36"
2026-11-02T10:40:11 10.10.6.14 "GET http://tools.example/dl/pdfmerge_setup_2.1.exe" 200 184320 "http://tools.example/pdfmerge" "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36"
```

**Interpretation:** now one line reads "who (source), what (URL), with what (User-Agent), and how it went (code, size)". You can see straight away which program made a request like the third line, which downloaded a 184,320-byte executable. [Caution] This only works for **plaintext HTTP**. With HTTPS the pcap has neither URL nor User-Agent, so you need the proxy's logs from TLS interception or endpoint records (part 5). And depending on whether the pcap was captured **in front of** the proxy (user side) or **behind** it (internet side), the source address may be the PC or the proxy itself (lesson 1.11).

## 3. Step 1: the User-Agent inventory, this segment's "faces" { #ua-inventory }

```bash
tshark -n -r day.pcap -Y http.request -T fields -e http.user_agent | sort | uniq -c | sort -rn
```

**(Actual output)**

```text
   2823 Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36
    951 Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:144.0) Gecko/20100101 Firefox/144.0
    777 Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36 Edg/141.0.0.0
     30 VendorUpdate/5.3 (Windows)
```

Pipe tshark's `-T fields` output into `sort | uniq -c` and a list like this comes out quickly (lesson 1.10). There are only four faces: Chrome, Firefox, Edge, and an updater called `VendorUpdate/5.3`. No unfamiliar faces. **By User-Agent alone, this segment looks clean.** Stop here and the lab fails.

Whether `VendorUpdate/5.3` really is that company's updater is checked against the administrators' allow list (lesson 2.2, section 5). In this lab we assume it's an allowed program.

## 4. Step 2: header counts, this segment's "gait" { #header-count }

Remember from lesson 2.1 that `curl` sent three headers and the browser fourteen? A User-Agent can be faked in one line, but not many programs imitate **the whole combination of headers**. Count the header lines per request, by source and site. The sub-resource host `cdn.example.net` is excluded because it's too numerous.

```bash
tshark -n -r day.pcap -Y 'http.request && http.host != "cdn.example.net"' -T fields -E aggregator='|' \
  -e ip.src -e http.host -e http.request.line \
  | awk -F'\t' '{n=split($3,a,"|"); print $1, $2, n}' | sort | uniq -c | sort -k2,2 -k3,3
```

- `-e http.request.line`: the **header lines** after the request line. There are several, so one cell holds several values (lesson 1.10, section 7.2).
- `-E aggregator='|'`: joins those values with `|` instead of commas. Header **values** contain commas (like `Accept`'s value), so joining with commas gives the wrong count. My first count with commas came out too high, which is why I switched.
- `awk ... split($3,a,"|")`: the number of `|`-separated pieces is the number of header lines.

**(Actual output, the 10.10.6.14 part and one other PC)**

```text
    144 10.10.6.14 cdn-sync.example 3
     31 10.10.6.14 docs.example.com 10
     24 10.10.6.14 intranet.lab.example 10
     19 10.10.6.14 jobs.rival.example 10
     18 10.10.6.14 mail.example.org 10
     26 10.10.6.14 news.example 10
      6 10.10.6.14 update.vendor.example 3
     ...
     36 10.10.7.11 docs.example.com 10
     29 10.10.7.11 intranet.lab.example 10
     30 10.10.7.11 mail.example.org 10
     31 10.10.7.11 news.example 10
      6 10.10.7.11 update.vendor.example 3
```

Two things show.

- Browser requests from every PC have **10** header lines and the updater **3**. That's this segment's "normal gait".
- **Only `10.10.6.14`** (hq-rd-04) sent **3-line** requests to `cdn-sync.example`, **144 times**. No other PC has this site at all.

So what User-Agent did those 3-line requests use? Step 1's inventory had no unfamiliar faces, so it must have borrowed one of the existing ones.

```bash
tshark -n -r day.pcap -Y 'http.host == "cdn-sync.example"' -T fields -e http.user_agent | sort | uniq -c
```

**(Actual output)** `144 Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36`

A User-Agent **identical, character for character**, to the real Chrome. These 144 were hiding among the 2,823 Chrome requests of step 1. Same face, different gait: none of the `Accept-Language`, `Accept-Encoding`, `Sec-Fetch-*` or cookies Chrome sends when opening a page (lesson 2.1, section 6.2, question 5).

## 5. Step 3: hours of activity, when this segment "moves" { #hours }

People arrive, work, eat lunch and go home. Look at the **earliest and latest hour** (UTC) at which requests appear, by source and site.

```bash
tshark -n -r day.pcap -Y 'http.request && http.host != "cdn.example.net"' -T fields -e ip.src -e http.host -e frame.time_epoch \
  | awk -F'\t' '{h=strftime("%H",$3,1); k=$1" "$2; c[k]++;
                 if(!(k in mn)||h<mn[k])mn[k]=h; if(!(k in mx)||h>mx[k])mx[k]=h}
                END{for(k in c) print k, c[k], mn[k]"-"mx[k]}' | sort
```

- `strftime("%H",$3,1)`: turns Unix time into the **UTC** hour; the final argument `1` means UTC (GNU awk). Fixed to UTC to avoid the time-zone trap from lesson 1.10.
- `mn[k]`, `mx[k]`: remember the earliest and latest hour for each group.

**(Actual output, the 10.10.6.14 part)**

```text
10.10.6.14 cdn-sync.example 144 00-23
10.10.6.14 docs.example.com 31 08-17
10.10.6.14 intranet.lab.example 24 08-17
10.10.6.14 jobs.rival.example 19 09-17
10.10.6.14 mail.example.org 18 08-17
10.10.6.14 news.example 26 08-17
10.10.6.14 update.vendor.example 6 00-20
```

Browser requests from the other PCs were all between 08 and 17 as well **(actual output)**. So human web use on this segment is concentrated in **working hours**, and only two things appear all day (00–23): `update.vendor.example` (every PC) and **`cdn-sync.example` (10.10.6.14 only)**. The small-hours packets came from these two programs.

!!! info "[Supplement] When there are no logon/logoff records"
    Without logon/logoff records, human activity is hard to pick out directly, so we turn to other clues. This lab is exactly that case. With the endpoint's logon records (lesson 1.11, section 2.2) you could tell directly who was at the keyboard; without them you estimate from **hours of activity, intervals, sub-resource requests and human irregularity**. It's an estimate, so the report says so.

## 6. Step 4: intervals, this segment's "rhythm of steps" { #intervals }

Measure the intervals between requests from the same source to the same site, and compute the mean, standard deviation, minimum and maximum. Human browsing is irregular; programs are often regular (the 900 seconds of lesson 1.10, the five minutes of lesson 1.11).

```bash
for h in cdn-sync.example update.vendor.example jobs.rival.example; do
  tshark -n -r day.pcap -Y "http.request && http.host == \"$h\" && ip.src == 10.10.6.14" -T fields -e frame.time_epoch \
  | awk -v h=$h 'NR>1{d=$1-p; s+=d; ss+=d*d; n++; if(n==1||d<mn)mn=d; if(n==1||d>mx)mx=d} {p=$1}
                 END{m=s/n; printf "%-22s n=%d mean=%.1f sd=%.1f min=%.1f max=%.1f\n", h, n+1, m, sqrt(ss/n-m*m), mn, mx}'
done
```

**(Actual output)**

```text
cdn-sync.example       n=144 mean=600.0 sd=2.5 min=594.3 max=605.7
update.vendor.example  n=6 mean=14400.0 sd=0.0 min=14400.0 max=14400.0
jobs.rival.example     n=19 mean=1601.6 sd=1663.5 min=4.8 max=5652.3
```

- **`cdn-sync.example`:** mean **600 seconds (10 minutes)**, standard deviation 2.5 seconds, barely wavering between 594 and 606 seconds. 144 a day = 24 hours × 6. **A machine's rhythm.** The few seconds of wobble may be deliberate "jitter": many tools shake their intervals slightly to evade detection.
- **`update.vendor.example`:** exactly every four hours (14,400 seconds). Also a machine's rhythm, but it appears identically on every PC and is an allowed program.
- **`jobs.rival.example`:** intervals range wildly from 5 seconds to an hour and a half; the standard deviation is as large as the mean. Closer to **a human rhythm**. Looking at the request lines, each page carries `Sec-Fetch-User: ?1`, followed by a cluster of sub-resource requests (lesson 2.1, section 6.7).

By now `cdn-sync.example` has narrowed to "something pretending to be Chrome, sending requests every ten minutes all day that get no content back (`204`)". Look at the request paths too.

**(Actual output, beginning)**

```text
1793577902.857440000	198.51.100.66	/api/ping?id=7f3a&n=0
1793578501.155126000	198.51.100.66	/api/ping?id=7f3a&n=1
1793579101.926539000	198.51.100.66	/api/ping?id=7f3a&n=2
1793579698.945641000	198.51.100.66	/api/ping?id=7f3a&n=3
```

`id=7f3a` looks like an identifier for the infected device, and `n=` like an incrementing counter. The response is a bodyless `204 No Content` every time, the shape lesson 2.2's table described as "common as a beacon's nothing-to-do reply".

### 6.1 Search autocomplete: the rhythm of typing { #typing-cadence }

Let's apply rhythm to a much smaller time scale. Each time you type a character into a search box, the browser sends an **autocomplete** request: type `r` and it asks `q=r`; add `i` and it asks `q=ri`. So the gaps between these requests are **the gaps between key presses** — the rhythm of typing.

A question: how even is human typing? Less than you'd think. Familiar words go fast, unfamiliar ones slow; we pause between words and backtrack to fix typos. A program feeding characters in one at a time, on the other hand, spaces them **as if with a ruler**. It's the difference between a person at the piano and a pianola. Where the analogy breaks: a pianola can be made to wobble its tempo on purpose, and a program can scatter its gaps to imitate a person. So look not at **one** gap, but at **typo fixes, pauses, and what follows** as well.

**Command:** from `extra.pcap`, select only autocomplete requests and extract the time since the previous **displayed** request.

```bash
tshark -n -r extra.pcap \
  -Y 'http.request && http.request.uri contains "/complete" && ip.src == 10.10.6.14' \
  -T fields -e frame.time_delta_displayed -e http.request.uri
```

- `-Y '… contains "/complete" && ip.src == 10.10.6.14'`: **display** only this PC's autocomplete requests.
- **`frame.time_delta_displayed`**: the time between this packet and **the previous displayed packet**. It's the gap between packets that passed the filter, so the filter defines what the value means. Plain `frame.time_delta` is the gap to **the previous captured packet** (responses and ACKs included), which isn't the typing rhythm. Sure enough, for the second request `frame.time_delta` was 0.366 s while `frame.time_delta_displayed` was 0.409 s (actual output).

**(Actual output, `10.10.6.14`)**

```text
0.000000000	/complete?q=r&client=web
0.408719000	/complete?q=ri&client=web
0.309211000	/complete?q=riv&client=web
0.233064000	/complete?q=riva&client=web
0.310827000	/complete?q=rival&client=web
0.968358000	/complete?q=rival%20&client=web
1.873570000	/complete?q=rival%20s&client=web
0.419447000	/complete?q=rival%20sa&client=web
0.311372000	/complete?q=rival%20sal&client=web
0.246704000	/complete?q=rival%20salr&client=web
0.196930000	/complete?q=rival%20salry&client=web
0.539447000	/complete?q=rival%20salr&client=web
0.388602000	/complete?q=rival%20sal&client=web
0.160333000	/complete?q=rival%20sala&client=web
0.188103000	/complete?q=rival%20salar&client=web
0.201145000	/complete?q=rival%20salary&client=web
```

Read it line by line and a person appears. `rival` is typed at 0.2–0.4 s gaps, then after the space there's a **1.9-second pause** (thinking of the next word). After mistyping `salry`, two characters are **deleted** (`salr`, `sal`) and retyped as `sala`, `salar`, `salary`. `%20` is how a space is written in a URL. About 0.8 s later the results page `/search?q=rival+salary` opens (the second line of the combined log), carrying `Sec-Fetch-User: ?1` (navigation started by a user action) (lesson 2.1).

Change the command to `ip.src == 10.10.8.20`:

**(Actual output, `10.10.8.20`, first part)**

```text
0.000000000	/complete?q=g&client=web
0.151363000	/complete?q=gp&client=web
0.151883000	/complete?q=gpu&client=web
0.148726000	/complete?q=gpu%20&client=web
0.149628000	/complete?q=gpu%20p&client=web
…
0.148374000	/complete?q=gpu%20price&client=web
3598.861345000	/complete?q=g&client=web
0.149114000	/complete?q=gp&client=web
```

Gaps stick to 0.148–0.152 s, there's no pause around the space, and no typos. Then **3,598.86 s (about an hour) later** the same word is typed again from the start. That line exists because `frame.time_delta_displayed` measures from "the previous displayed packet": it's the gap between two runs, not between characters, so pull such large values out before calculating statistics.

Leave out gaps over five seconds (between runs) and the first line (0), then compute statistics.

```bash
… | awk -F'\t' 'NR>1 && $1<5 {d=$1; s+=d; ss+=d*d; n++; if(n==1||d<mn)mn=d; if(n==1||d>mx)mx=d}
      END{m=s/n; printf "n=%d mean=%.3f sd=%.3f min=%.3f max=%.3f\n", n, m, sqrt(ss/n-m*m), mn, mx}'
```

**(Actual output)**

```text
10.10.6.14  n=15 mean=0.450 sd=0.427 min=0.160 max=1.874
10.10.8.20  n=16 mean=0.149 sd=0.001 min=0.148 max=0.152
```

**Interpretation:** `10.10.6.14` wobbles with a standard deviation (0.427 s) nearly as large as its mean, and shows typo fixes and thinking pauses, supporting the hypothesis of **a person typing**. `10.10.8.20`, with a standard deviation of 0.001 s and the same string exactly an hour apart, is **a program**. On top of that, it used Chrome's User-Agent yet had no `Sec-Fetch-*`, no `sec-ch-ua`, no `Referer` and no cookie (the combined log shows Referer as `-`). But [Caution] "a program" and "malicious" aren't the same claim. Searching for a product price at 2 and 3 a.m. could be someone's **price-checking script**. Judge after checking with that PC's owner and its software inventory.

Another place this helps: when one account seems to be in use from two places at once, if one side types like a person and the other mechanically, it can point to the hypothesis "a program is using a hijacked session". Conversely, as here, a person's search terms are plainly visible, so this record is also **personal information**. Don't copy search terms that fall outside the investigation's scope into the report.

## 7. Step 5: seeing the past through cookies { #cookies }

Now to the human side. The user of `10.10.6.14` opened the competitor's recruitment site `jobs.rival.example` 19 times during working hours. Since when have they been looking at it? We have only one day of pcap, but we look at the cookies using lesson 2.3's method.

```bash
tshark -n -r day.pcap -Y 'http.request && ip.src == 10.10.6.14 && http.cookie && http.host != "cdn.example.net"' \
  -T fields -e http.host -e http.cookie | sort -u
```

**(Actual output)**

```text
docs.example.com	_ga=GA1.1.16400249.1783036800
intranet.lab.example	_ga=GA1.1.19789581.1773446400
jobs.rival.example	_ga=GA1.1.18205781.1773792000
mail.example.org	_ga=GA1.1.16424006.1782777600
news.example	_ga=GA1.1.13668194.1785715200
```

There's **one** `_ga` value per site: the same browser store kept sending the cookie it received from each site. Convert the last number to a date.

```bash
date -u -d @1773792000 +%F
```

**(Actual output)**

| Site | Last number of `_ga` | Date (UTC) |
| --- | --- | --- |
| `jobs.rival.example` | 1773792000 | **2026-03-18** |
| `intranet.lab.example` | 1773446400 | 2026-03-14 |
| `mail.example.org` | 1782777600 | 2026-06-30 |
| `docs.example.com` | 1783036800 | 2026-07-03 |
| `news.example` | 1785715200 | 2026-08-03 |

Following lesson 2.3, section 3's interpretation (last number = the time the cookie was first created), this browser store first received the competitor's recruitment-site cookie on **18 March 2026**. One day of pcap reached back **seven and a half months**. The internal intranet cookie dating from 14 March is interesting too. This browser store may have come into use in mid-March (a new PC, a new browser profile, cookies cleared). If so, 18 March is "four days after the store came into being", and the possibility remains that the site was visited **before** that from another store. That's what lesson 2.3, section 4's "a user is a store" means.

!!! warning "[Caution] The cookies in this lab are invented values"
    The `_ga` values in the lab pcap were made to show the structure. With real evidence, ① check the value format and the basis of the interpretation as lesson 2.3 cautions, ② bound it with browser cookie-lifetime caps (Chrome 400 days, Safari 7 days), and ③ check it against the endpoint's cookie database and past proxy-log records.

### 7.1 When the cookie is older than the evidence window { #older-evidence }

Let's apply the same method to the download request in `extra.pcap`: the third line of the combined log, where `10.10.6.14` downloaded `pdfmerge_setup_2.1.exe` from `tools.example` at 10:40:11. The cookie on that request:

```bash
tshark -n -r extra.pcap -Y 'http.request && http.cookie' -T fields -e ip.src -e http.host -e http.cookie | sort -u
```

**(Actual output)**

```text
10.10.6.14	search.example	sid=K7d2Q9
10.10.6.14	tools.example	_ga=GA1.1.27166540.1792368000
```

`date -u -d @1792368000 +%F` gives **2026-10-19** (actual output). By lesson 2.3's interpretation, this browser store had already visited `tools.example` **two weeks earlier**. But our evidence covers only 11-02. And the `cdn-sync.example` beacon from steps 3–4 was already running **from midnight**. So the program behind the beacon arrived **before** this evidence window began.

What now? You could write "one day of evidence can't establish when the infection happened" and stop there. But the cookie has told you **how far back to look**. That's the basis for deciding whether to request earlier data.

- **What:** `10.10.6.14`'s proxy logs (`access.log` and section 2.1's `useragent.log`, including rotated files), DNS records for the period, and pcap if any survives.
- **From when:** the cookie's 10-19 is the **latest** possible first visit, so ask from a little earlier. The response header `Last-Modified: Mon, 12 Oct 2026 03:10:00 GMT` (the file's last modification time, as the server claims it) is another clue: the file may have been available from 10-12, so request **10-12 to 11-01**.
- **Why that range:** the wider the request, the more time, storage and other staff members' personal information comes with it. If you can explain "why this range" with the cookie and the response header, the request is easier to get approved and the scope easier to defend in the report later.
- **How urgently:** logs get deleted according to rotation settings (section 2.1's "Context"). First check whether two-week-old logs still exist or are about to go, and ask for them to be preserved.

[Caution] The cookie date only says "when this store first received a cookie from that site". It doesn't mean something was **downloaded** that day, nor that it was the first visit (if cookies were cleared, the first visit could be earlier). So use the cookie to decide where to look next, and confirm conclusions with the earlier logs.

### 7.2 Extracting the downloaded file and checking it by hash { #extract-and-hash }

**(Hypothetical, continued)** The endpoint team examines `10.10.6.14` (hq-rd-04) and reports two things: ① the process connecting to `198.51.100.66` is `pdfmerge_helper.exe`, and ② the Downloads folder holds `pdfmerge_setup_2.1.exe` (created 10-19) and `pdfmerge_setup_2.1 (1).exe` (created 11-02 10:40), and the first 16 hex digits of both SHA-256 hashes are `bb8b38e01ca74921`.

The hypothesis now: **"the beacon program arrived with an installer downloaded from `tools.example`."** If the file in the pcap matches the file on the endpoint, one link in that chain (file that came over the network = file on the endpoint) is confirmed.

**Command:** extract files carried over HTTP from the pcap.

```bash
mkdir objs
tshark -n -r extra.pcap --export-objects http,objs
ls objs | wc -l
sha256sum objs/pdfmerge_setup_2.1.exe
file objs/pdfmerge_setup_2.1.exe
```

- `--export-objects http,objs`: writes HTTP response bodies out as files in the `objs` folder, named from the last part of the URL.
- `sha256sum`: the extracted file's hash.
- `file`: the file's real type (judged by content, not extension).

**(Actual output)**

```text
37
bb8b38e01ca749210db6a5f61cefe55859ba4b63a6d44766e1d7523e78d6e273  objs/pdfmerge_setup_2.1.exe
objs/pdfmerge_setup_2.1.exe: MS-DOS executable, MZ for MS-DOS
```

Thirty-seven files came out, because every autocomplete response was extracted too. [Caution] My first attempt added `-Y 'http.host == "tools.example"'` to extract only that site's objects, but with tshark 4.2.2 in this environment **all 37 came out regardless of the filter** (actual output). Don't expect a display filter to limit object export; pick by name or hash afterwards.

The extracted installer's hash starts `bb8b38e01ca74921`, **the same** as the endpoint team's value. `file` also shows the Windows executable marker (`MZ`). And the size, 184,320 bytes, equals the `Content-Length` in the combined log, confirming the capture held the whole file without gaps.

**Interpretation:** ① Confirmed: the file received over HTTP at 10:40 on 11-02 and both installers on the endpoint have **identical content**. ② Supported hypothesis: the first installer received on 10-19 was the same file, and installing it brought in `pdfmerge_helper.exe`, which sends the beacon. The cookie date (10-19) and the endpoint file time (10-19) line up. ③ Still needed: whether the 10-19 proxy logs (requested in section 7.1) actually record a download; whether running the installer creates `pdfmerge_helper.exe` (in an isolated analysis environment); and whether `tools.example` is a legitimate site whose file was swapped, or a lure from the start. [Caution] Matching hashes only tell you "same file". Judging it "malicious" takes separate file analysis or reputation data. And the extracted file is an executable, so handle it **only in an isolated analysis environment** (lesson 1.5, section 7.4).

## 8. Writing it up { #report }

- **Observations (facts):**
    - On 2026-11-02, at this capture point, HTTP requests showed four User-Agent values.
    - Only `10.10.6.14` sent requests to `cdn-sync.example` (`198.51.100.66`): 144 of them, at a mean interval of 600 seconds (standard deviation 2.5 seconds), continuing from 00:00 to 23:00.
    - Those requests used the same User-Agent as genuine Chrome but carried three header lines (the same PC's browser requests carried ten). Every response was `204`.
    - The same PC opened `jobs.rival.example` 19 times during working hours (09:00–17:00). The last value of the `_ga` cookie on requests to that site corresponds to 2026-03-18.
    - (`extra.pcap`) The same PC's autocomplete requests had a mean gap of 0.450 s with a standard deviation of 0.427 s, including typo fixes and a 1.9 s pause. `10.10.8.20`'s autocomplete requests had a mean of 0.149 s with a standard deviation of 0.001 s, repeating the same string at 02:00 and 03:00.
    - (`extra.pcap`) At 10:40:11 the same PC downloaded `pdfmerge_setup_2.1.exe` (184,320 bytes) from `tools.example`. The request's `_ga` cookie corresponds to 2026-10-19 and the response's `Last-Modified` to 2026-10-12. The SHA-256 of the file extracted from the pcap matched both files in the Downloads folder reported by the endpoint team.
- **Interpretation (hypotheses):**
    - The `cdn-sync.example` traffic appears to be periodic check-ins (beaconing) by **an automated program imitating Chrome**, not a person's browser.
    - The recruitment-site visits appear to be human browsing, and by this browser store may have continued since mid-March at the latest.
    - Whether the two activities are related isn't yet known.
    - The beacon program (`pdfmerge_helper.exe`) arrived with an installer downloaded from `tools.example` around 2026-10-19.
    - `10.10.8.20`'s autocomplete requests were sent by a script, not a person (whether malicious is unknown).
- **Evidence still needed:**
    - Proxy logs for 2026-10-12 to 11-01 (`access.log`, `useragent.log`, rotated files) and DNS records: the actual download record on 10-19.
    - Whether running the installer in an isolated environment creates `pdfmerge_helper.exe`, and what `tools.example` really is.
    - DNS records for `cdn-sync.example` (lessons 2.6–2.7) and when it first appeared.
    - Pcaps and proxy logs from other days (when did the ten-minute rhythm start?).
    - Whether the same rhythm appears on PCs in other segments (scoping).
    - For the recruitment-site visits, whether HR or legal needs to make a judgement.
- **Limits of the observation:**
    - One day, plain HTTP only. This method can't see headers of HTTPS traffic.
    - The cookie interpretation relies on a widely used interpretation, not official documentation.
    - The endpoint details for `extra.pcap` (process, file times, hashes) were reported by the endpoint team and not verified by me.

As the last item suggests, the recruitment-site visits may be **an HR matter, not a security incident**. The investigator records the facts accurately and leaves it to the authorised departments to decide how to handle them.

## 9. Summary { #summary }

- The data formats you have aren't always ideal. A pcap with headers is often more flexible for profiling than proxy logs without them.
- The User-Agent inventory alone found nothing (no unfamiliar faces). Header counts (3 lines versus 10) found the 144 requests **hiding inside the same User-Agent**.
- Human web use clustered in working hours (08–17), and only two programs appeared all day.
- The standard deviation of intervals separated people from machines: 10 minutes ± 2.5 seconds (machine), exactly 4 hours (the allowed updater), 5 seconds to 1.5 hours (human).
- Cookies let one day of pcap read a first visit seven and a half months earlier (2026-03-18), with the "store" caveat attached.
- From the proxy, configuration, logs and cache are collected together; reading the configuration first revealed the User-Agent was in a separate file. Instead of stitching two logs by time, tshark's `http.response_in` (which needs two-pass `-2`) paired requests and responses in the pcap into a combined log.
- Measuring typing rhythm with `frame.time_delta_displayed` on autocomplete requests separated a person with typo fixes and pauses (standard deviation 0.427 s) from a ruler-straight script (0.001 s).
- A cookie older than the evidence window (10-19) and `Last-Modified` (10-12) set the range for requesting earlier data, and the hash of the installer extracted from the pcap confirmed it was the same file as on the endpoint.
- Write results up as facts, hypotheses, evidence needed and limits.

## Review questions { #review }

**Question 1. (Strategy)** In section 3 the User-Agent inventory looked clean, yet we didn't stop. Besides this lab's method, give at least two other ways to find a program hiding inside the same User-Agent.

??? success "Answer and explanation"
    ① **The number and order of headers** (this lab); ② **combinations of header values**: for the same browser, the values of `Accept`, `Accept-Language` and `Accept-Encoding` are nearly identical across PCs; ③ **presence of Client Hints and `Sec-Fetch-*`** (lesson 2.1): claiming to be Chrome without `sec-ch-ua` is odd; ④ **presence of cookies**: browsers used by people send cookies for sites they visit often; ⑤ **hours and intervals** (sections 5–6); ⑥ for HTTPS, **TLS handshake fingerprints** (Part 5): the same User-Agent with a different TLS library gives a different fingerprint. Whatever the method, don't conclude from one alone; look at several characteristics together.

**Question 2. (Reading a command)** What goes wrong if you count section 4's command without `-E aggregator='|'`, joining with commas?

??? success "Answer and explanation"
    `-T fields` joins several values in one cell with **commas** by default (lesson 1.10, section 7.2). But header lines **themselves** contain commas: `Accept: text/html,application/xhtml+xml,...` or `Accept-Encoding: gzip, deflate, br, zstd` is one line with several commas. So splitting on commas gives a count **larger** than the number of header lines, and the more commas a browser's values contain, the more wrong it is. In this lab too, my first comma-based count came out too high. Using a separator that doesn't appear in header values (`|`) gives the right count.

**Question 3. (Calculation)** In section 6, the 144 requests to `cdn-sync.example` spanned the day. If the interval were exactly 600 seconds, how many should there be in a day (86,400 seconds), and does it match?

??? success "Answer and explanation"
    86,400 ÷ 600 = **144**, exactly matching the lab's 144. "Requests per day = day ÷ interval" fitting this neatly is itself a sign of **a program that never stops**: people sleep, turn PCs off and leave their desks. Conversely, if the number falls short, the PC was off, the network dropped, or capture missed a period, and looking for those gaps can reveal the PC's usage pattern (lesson 1.10, question 5).

**Question 4. (Interpretation)** `update.vendor.example` also appeared all day, exactly every four hours. Why didn't we suspect it like `cdn-sync.example`? What should still be checked?

??? success "Answer and explanation"
    ① It appeared with the same rhythm on **every PC** (the shape of a program deployed organisation-wide). ② Its User-Agent is its own name, and its header combination is the same on every PC. ③ We assumed it's on the allow list. `cdn-sync.example`, by contrast, went from **one PC only**, **under someone else's name (Chrome)**, **to a destination not on the allow list**. Still check that `update.vendor.example`'s destination address (`203.0.113.120`) really belongs to that company, that response sizes are as usual, and the program file's signature: supply-chain attacks can **abuse legitimate update paths**.

**Question 5. (Common misconception)** "`cdn-sync.example` has CDN in its name and the responses were `204`, so no content was exchanged and it's harmless." What's wrong?

??? success "Answer and explanation"
    ① Anyone can choose a name; `cdn` and `sync` are common words used to look normal. ② `204` may mean **the server had no command to send at that moment**. A beacon gets "nothing to do" most of the time, then a different response (200 with a body) the moment the attacker queues a command. ③ The requests carry information too: `id=7f3a` looks like a device identifier, `n=` like a counter, and the request itself signals "this device is alive". ④ Above all, **imitating Chrome** is not how legitimate programs behave. So look in other days' records for non-`204` responses, and at what happened on the PC right after them.

**Question 6. (Changed conditions)** You have to do the same investigation, but this time with no pcap, only Squid logs in lesson 1.3's **default format** (no User-Agent). Which steps of this lab can you do, and which can't you?

??? success "Answer and explanation"
    **Can do:** section 5's hours (the log's times and source addresses), section 6's intervals (time differences between the same address and destination), response codes and sizes (`204` and 0 bytes), request URLs (`/api/ping?id=7f3a&n=...`). In fact, these alone are enough to expose the all-day ten-minute rhythm. **Can't do:** section 3's User-Agent inventory, section 4's header counts and section 7's cookies. So the fact that it "imitated Chrome" and the recruitment site's first-visit time can't be known. When the available format isn't ideal, **do what the fields you have allow first**, and recommend adding User-Agent to the log format for the future (lesson 1.3).

**Question 7. (Interpretation)** In section 7, the intranet cookie dated from 14 March and the recruitment-site cookie from 18 March. Give two interpretations of these two dates, and say how you'd check each.

??? success "Answer and explanation"
    **Interpretation ①:** this browser store came into being around 14 March (a new PC, a new profile, all cookies cleared). Then the cookie for the intranet the employee uses daily was recreated that day, and the recruitment site may have been viewed earlier. Check: PC issue or reinstall records, the creation time of the endpoint's browser profile, and proxy logs before 14 March for the same PC's intranet and recruitment-site access. **Interpretation ②:** the store existed earlier and only the intranet cookie changed that day (e.g. a change to the intranet's analytics setup). Then 18 March is more likely the recruitment site's first visit. Check: whether other PCs' intranet cookie dates also cluster around 14 March. If they do, it's a change on the site's side.

**Question 8. (Application)** You want to turn this lab's method into organisation-wide continuous detection. What rules would you make, and what would you watch out for?

??? success "Answer and explanation"
    For example: ① "the same source requests the same destination more than 50 times a day with an interval standard deviation under 5% of the mean" (rhythm); ② "a browser User-Agent with far fewer headers than that browser normally sends" (gait); ③ "browser-shaped requests outside working hours" (hours); ④ "regular requests to a never-before-seen destination" (novelty). Watch out that ① legitimate programs (updaters, monitoring, messengers) are regular too, so maintain an **allow list** alongside; ② tools with large jitter can evade standard-deviation thresholds; ③ HTTPS hides headers, so flow- and TLS-fingerprint-based rules are needed. Record each rule's basis, creation date and false-positive cases.

**Question 9. (Reading commands)** In section 2.2, what happens to the combined log if you build the request list without `-2`, and why?

??? success "Answer and explanation"
    The request side's `http.response_in` comes out **entirely empty**, so awk finds no responses and every line's code and size become `-`. By default tshark reads the file once, front to back; when it reads a request packet, the response is **still ahead**, so it can't yet know "the response is in frame N". `-2` reads to the end once to pair things up, then reads again to print. The response side's `http.request_in` points back to a request already seen, so a single pass fills it. That gives an alternative: extract `http.request_in` and `http.response_for.uri` on the response list and join from the response side. **[Changed]** Wireshark's field reference lists `http.response_for.uri` only up to the 4.2 series and not in 5.0 (checked: 2026-12-09), so on newer versions first check it exists with `tshark -G fields | grep http.response_for`. `http.request_in` and `http.response_in` are still there in 5.0.

**Question 10. (Common misconception)** "Just measure typing gaps with `frame.time_delta`." What value did this lab give, and what's wrong?

??? success "Answer and explanation"
    `frame.time_delta` is the time since **the previous captured packet**, so it measures the gap to the previous autocomplete response or an ACK. For the second request, `frame.time_delta` was 0.366 s while `frame.time_delta_displayed`, the real gap between key presses, was 0.409 s (section 6.1). If packets from other connections or PCs fall in between, the difference grows. Filter so **only one PC's autocomplete requests are displayed**, then use `frame.time_delta_displayed`; and since that value is measured from "the previous displayed" packet, large values **between runs** like 3,598 s get mixed in, so pull them out of the statistics.

**Question 11. (Judgement)** Section 7.1 requested earlier data from 2026-10-12. Why not just from the cookie date (10-19)? And why not simply ask for "three months of everything"?

??? success "Answer and explanation"
    The cookie date is when the store **first received** the cookie, which doesn't rule out earlier visits or downloads (cookies may have been cleared). The response's `Last-Modified` (10-12) is the file's modification time as the server claims it, a clue to the **earliest** point the file could have been downloaded. Hence 10-12. Not asking for three months: ① time and storage, ② unrelated staff members' personal information comes along with it, and ③ you need to justify "why this range" for the request to be approved and to defend the scope in the report later. If 10-12 to 11-01 shows no first download, widen the range then, with reasons.

## References { #references }

- Tools used in this environment: tshark 4.2.2, GNU awk (`strftime` with the UTC option), coreutils `sort`, `uniq`, `date` and `sha256sum`, capinfos. The lab pcap was assembled in Python, and outputs were obtained on 2026-11-05.
- Added sections (2.2, 6.1, 7.1, 7.2): tshark 4.2.2 (`-2`, `http.response_in`, `frame.time_delta_displayed`, `--export-objects`), GNU awk, `sha256sum`, `file`. The second pcap, `extra.pcap`, was assembled by me in Python (Scapy) (first 16 hex digits of SHA-256: 0aa474ae5c5e1ce0); outputs obtained on 2026-12-09.
- Wireshark, [tshark manual page](https://www.wireshark.org/docs/man-pages/tshark.html) (`-2` two-pass analysis, `--export-objects`), [HTTP display filter fields](https://www.wireshark.org/docs/dfref/h/http.html) (`http.response_in`, `http.request_in`, `http.response_for.uri`). Checked: 2026-12-09.
- This lab uses lessons 2.1 (request headers), 2.2 (response codes), 2.3 (tracking cookies) and 1.10 (building tables with tshark). See each lesson's references too.
- GNU, [Gawk manual: time functions](https://www.gnu.org/software/gawk/manual/html_node/Time-Functions.html). `strftime([format [, timestamp [, utc-flag]]])`.
- Protocol hierarchy box (section 2, 2026-12-14): tshark 4.2.2 (`-z io,phs`; heuristics listed with `tshark -G heuristic-decodes`). `phs-demo.pcap` was built with Python (Scapy) (148 packets, SHA-256 prefix d9b2975faa18a112).

!!! note "About this page"
    A personal study note, rewritten in my own words from several learning resources. The lab procedure and practice pcap are my own, and the scenarios are hypothetical.
