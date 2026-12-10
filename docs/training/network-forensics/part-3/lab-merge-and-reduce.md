---
title: "3.6 — Lab guide: merging and reducing nfcapd data"
tags:
  - training
  - network-forensics
  - netflow
  - nfdump
  - lab
---

# 3.6 — Lab guide: merging and reducing nfcapd data { #lab-merge-and-reduce }

!!! abstract "Scope of this lesson"
    - Reading flows from two collection points (the core switch and the user-segment sensor) in one go with `-M` (tested)
    - [Caution] Merge them as they are and **the same connection is counted twice**. Seeing the byte totals come out exactly doubled
    - Setting a rule for "which collection point each record comes from" and building one evidence set with no overlap (`-w`)
    - Two ways to reduce: **filtering** (keep only the records you need, unchanged) and **writing summaries** (`-a`, `-A`). The traps in summarised files
    - Verifying a file before handing it over: `-v`, file hashes versus content hashes, and what to write down

!!! note "Lab environment and notation"
    **(Actual output)** was produced in this working environment (Ubuntu 24.04) on 2026-12-09, using nfdump 1.7.3 (the distribution package) and GNU coreutils. The data is the week of flows (`flows/core`, `flows/user`) for the fictional company built in lesson 3.4, and the whole case is **(Hypothetical)**. Commands were run in the lesson 3.4 working folder with `TZ=Asia/Seoul`. Hash values show only the first 16 characters.

## 0. Lab overview { #overview }

**Goal.** In lesson 3.5 we queried the core switch flows and the user-segment sensor flows **separately**. This time we combine them into **a single evidence set**. We merge them so no connection is counted twice, keep only the parts relevant to the incident to cut the size down, and finish with the verification and notes needed to hand it to someone else.

**Why it matters.** In a real investigation, flows rarely come from just one place. Routers at head office and branch offices, data-centre switches and cloud flow logs all pile up separately. Wanting to query them all at once is natural, but merge them without thinking and **the numbers go wrong**. If "1 GB was exfiltrated" turns out to be 0.5 GB counted twice, that figure travels straight into the report and on into legal decisions. And since you can't hand over hundreds of GB of flows wholesale, you have to reduce them, and **how you reduce them changes the nature of the evidence**.

**Approach.**

**Figure 1. How this lab runs**

```mermaid
flowchart TD
    A["Flows from two collection points<br/>flows/core, flows/user"] --> B["Read them in one go<br/>-M"]
    B --> C{"Do the numbers add up?<br/>Compare with each read alone"}
    C -- Doubled --> D["Where do they overlap?<br/>Work out what each one sees"]
    D --> E["Set a provenance rule<br/>each record from one point only"]
    E --> F["Merge without overlap<br/>-w the sensor-only part"]
    F --> G["Reduce<br/>filter vs summarise"]
    G --> H["Hand over<br/>-v, hashes, notes"]
```

**What to look for:** the fork at C is the heart of this lesson. Without the habit of **checking a merged result against each source read on its own**, you'll end up trusting a doubled figure. Note the order of F and G too: remove the overlap first, then reduce. Do it the other way round and duplicates sneak into the reduced file.

## 1. Preparation { #prepare }

Start in the lesson 3.4 working folder. If `flows/core` and `flows/user` aren't there, build them first with the commands in [lesson 3.4, section 1](lab-visual-flow-analysis.md#prepare). As in lesson 3.5, set the time zone.

```bash
export TZ=Asia/Seoul
mkdir -p case
```

- `export TZ=Asia/Seoul`: sets time windows and printed times to KST ([lesson 3.5, section 1](lab-lateral-movement.md#prepare)).
- `mkdir -p case`: a folder for everything this lesson creates. Nothing is written into the original `flows/` folders. Only **reading** originals is basic evidence handling ([lesson 1.11, section 4](../part-1/network-evidence-acquisition.md#log-handling)).

## 2. Why merge, and why reduce? { #why }

**Situation.** A senior colleague tidying up the conclusions from lesson 3.5 asks: "Exactly how much went out on Saturday? And can you pull out just the flows for this incident and send them over to Legal?"

**Why do we need this?** The first question is easiest to answer by querying all the flows at once; the second needs a **new file** containing only what's needed. But with more than one collection point, a problem appears the moment you query them together. Why?

**Analogy: two CCTV cameras.** Say one camera covers the inside of an office and another covers the corridor. Anyone who leaves through the office door is caught **on both**. Count "people leaving" on both recordings and add them up, and everyone who went through the door is counted twice. So you have to decide **which camera counts whom**: for example, "people who only moved around inside the office are counted from the office camera; people who went through the door are counted from the corridor camera".

**Where the analogy breaks down.** With CCTV you can recognise "the same person" by their face. Flows carry no such unique marker. Two devices' records of the same connection differ by a few milliseconds, get split differently if their timeouts differ, and show different numbers if one of them samples ([lesson 3.2, section 2.3](netflow-collection-and-limits.md#duplicates)). So "delete identical lines" rarely works in practice; **setting rules based on what each point can see** is the more robust approach.

**How it actually works.** nfdump has no feature for recognising the same connection across records from different collection points and keeping only one. Group them with `-a` and records with the same 5-tuple are **added together**, so the numbers come out doubled. So the investigator sets a rule ("records in this range come only from this collection point"), filters according to it, and writes the result to a new file with `-w`. Reducing uses the same tool. `-w` writes the records that pass the filter **exactly as they were**, and if you add an aggregation option it writes **the aggregated result** instead. How those two differ as evidence is the subject of section 7.

## 3. Reading several folders at once: `-M` { #read-many }

**Goal.** Read flows from both collection points with one command and see what happens to the counts.

```bash
nfdump -R flows/core -I | grep '^Flows:'
nfdump -R flows/user -I | grep '^Flows:'
nfdump -M flows/core:user -R . -I | grep '^Flows:'
```

- First and second lines: the number of flows in each folder on its own. This is the baseline for comparison.
- `-M flows/core:user`: read the two folders `flows/core` and `flows/user`. The path before the colon is shared, and the names after it are treated as folders under the same parent.
- `-R .`: read **every file** in each folder. With `-M`, you don't put folder paths in `-r`/`-R`; you give paths relative to the **inside** of each folder.

**(Actual output)**

```text
Flows: 104048
Flows: 91341
Flows: 195389
```

104,048 + 91,341 = 195,389. The two folders have simply been read one after the other.

**Adding a condition: a file that exists on only one side.** `-M` assumes a file of the same name exists **in every folder** (the manual says so). But nfpcapd doesn't create a file for an interval with no packets ([lesson 3.3, section 3.1](nfcapd-nfdump.md#file-names)), so the user-segment sensor has gaps. Let's test with the first interval (midnight KST on 9 November; the file name is in UTC, so `202611081500`).

```bash
nfdump -M flows/core:user -r 2026/11/08/nfcapd.202611081500 -I | grep '^Flows:'
```

**(Actual output)**

```text
stat() error 'flows/user/2026/11/08/nfcapd.202611081500': File not found!
Flows: 6
```

The missing file produced an error and was **skipped**; only the six flows on the core side were read. It's convenient that it doesn't stop, but if you only look at the result it's easy to miss that one side's data was absent. When you use `-M`, don't throw the error output away: read it.

## 4. What happens if you just merge them: duplicates { #duplicates }

**Goal.** Recalculate two key figures from lesson 3.5 with `-M`, and compare them with the values from a single source.

```bash
nfdump -M flows/core:user -R . -q -N -A srcip,dstip -o 'fmt:%sa %da %fl %pkt %byt' \
  'src ip 10.10.5.12 and src port 445 and dst ip 10.10.6.23'
nfdump -R flows/core -q -N -A srcip,dstip -o 'fmt:%sa %da %fl %pkt %byt' \
  'src ip 10.10.5.12 and src port 445 and dst ip 10.10.6.23'
nfdump -M flows/core:user -R . -q -N -A srcip,dstip -o 'fmt:%sa %da %fl %pkt %byt' \
  'src ip 10.10.6.23 and dst ip 198.51.100.150'
```

- First: with both collection points merged, counts what went from port 445 on the admin PC to the user PC (the "amount pulled" from lesson 3.5, section 6).
- Second: the same question against the core flows only.
- Third: with both merged, counts what went out over SSH on Saturday (lesson 3.4).
- `-N`: prints bytes as plain numbers, so we can see exactly whether they've doubled.

**(Actual output)**

```text
      10.10.5.12       10.10.6.23    10   698456 1047497618
      10.10.5.12       10.10.6.23     5   349228 523748809
      10.10.6.23   198.51.100.150    20   708046 1058971968
```

**Result.** In the merged values, record count, packets and bytes are all **exactly doubled**. 523,748,809 bytes became 1,047,497,618, and Saturday's 529,485,984 bytes became 1,058,971,968, about 1.06 GB.

Let's confirm by eye that the same records really appear twice.

```bash
nfdump -M flows/core:user -R . -q -O tstart -o 'fmt:%ts %te %sa %sp %da %dp %pkt %byt' \
  'src ip 10.10.6.23 and dst ip 198.51.100.150' | uniq -c | head -4
```

- `-O tstart`: sorts by start time so identical records sit next to each other.
- `uniq -c`: collapses adjacent identical lines into one and prefixes how many times each appeared.

**(Actual output)**

```text
      2 2026-11-14 03:02:17.000 2026-11-14 03:04:25.256       10.10.6.23  57157   198.51.100.150     22    33655   50.3 M
      2 2026-11-14 03:05:15.593 2026-11-14 03:06:39.691       10.10.6.23  57161   198.51.100.150     22    33832   50.6 M
      2 2026-11-14 03:07:36.930 2026-11-14 03:09:17.078       10.10.6.23  57164   198.51.100.150     22    36139   54.1 M
      2 2026-11-14 03:10:12.283 2026-11-14 03:12:14.995       10.10.6.23  57167   198.51.100.150     22    35439   53.0 M
```

Every line appears twice. A connection from a user PC to the internet is seen by the user-segment sensor and by the core switch.

**Interpretation.** In this practice data both collection points' flows were built from the same packets, so the two records are **identical down to the last character**. Real devices aren't like that: the times differ slightly, one side samples, and different timeouts mean a different number of pieces. So deleting identical lines with `sort | uniq` only works in a lab; in practice you have to **work out where they overlap by range** and drop one side. That's the next section.

## 5. A rule for where each record comes from { #provenance }

**Goal.** Work out what each collection point sees, and build a rule for **which point each record is taken from**.

First: can you tell the source from the merged records? With NetFlow sent by a router, each record carries the address of the device that exported it (`%ra`), so you can. What about this data?

```bash
nfdump -M flows/core:user -R . -q -o 'fmt:%ra' | sort | uniq -c
```

- `fmt:%ra`: prints only the address of the exporting device (router).
- `sort | uniq -c`: counts how many records have each value.

**(Actual output)**

```text
 195389          0.0.0.0
```

All `0.0.0.0`. nfpcapd built these flows from pcaps, so there's no "exporting device". The moment you merge them into one file, **the records themselves can no longer tell you** whether they came from the core or the sensor. Provenance has to be kept through folder names, file names and the notes in section 8.

Now let's work out what each one sees. The user-segment sensor sees everything touching `10.10.6.0/24`; the core switch sees everything that **crosses** segments. That splits the records three ways.

**Figure 2. The rule deciding each record's source (Hypothetical)**

```mermaid
flowchart TD
    Q{"Are both addresses<br/>in 10.10.6.0/24?"}
    Q -- Yes --> S["Only the sensor sees it<br/>take from flows/user"]
    Q -- No --> R{"Is one address<br/>in 10.10.6.0/24?"}
    R -- Yes --> B["Both see it<br/>take from flows/core only<br/>drop the sensor's record"]
    R -- No --> C["Only the core sees it<br/>take from flows/core"]
```

**What to look for:** under this rule **every record comes from exactly one place**. The core was chosen for the overlapping middle box because it's the reference point that sees every connection crossing a segment, so you can compare these connections with those of other segments (servers, admins) through the same eyes. Choosing the sensor would also give a valid rule, but then the standard is mixed: "the user segment's external connections come from the sensor, every other segment's from the core".

Check with numbers that the rule fits the data.

```bash
nfdump -R flows/user -N -o 'fmt:%ts' 'src net 10.10.6.0/24 and dst net 10.10.6.0/24' | grep '^Summary' | cut -d, -f1-3
nfdump -R flows/user -N -o 'fmt:%ts' 'not (src net 10.10.6.0/24 and dst net 10.10.6.0/24)' | grep '^Summary' | cut -d, -f1-3
nfdump -R flows/core -N -o 'fmt:%ts' 'net 10.10.6.0/24' | grep '^Summary' | cut -d, -f1-3
```

- First: sensor records where both addresses are in the user segment (the left-hand box in Figure 2).
- Second: the rest of the sensor records, i.e. those with one end outside the segment (the sensor's side of the middle box).
- Third: core records touching the user segment (the core's side of the middle box).
- Why drop `-q` and pick out the `Summary` line at the end: if nothing matches, counting lines from `-q` output counts the single line "No matching flows" as 1. The summary line shows zero as zero.
- `cut -d, -f1-3`: keeps only flows, bytes and packets from the summary line.

**(Actual output)**

```text
Summary: total flows: 1931, total bytes: 392968280, total packets: 393252
Summary: total flows: 89410, total bytes: 4080846659, total packets: 4270621
Summary: total flows: 89410, total bytes: 4080846659, total packets: 4270621
```

**Result.** The sensor's 91,341 records split into 1,931 within the user segment and 89,410 with the outside, and those 89,410 match the corresponding core records **in count, bytes and packets**. The overlap is exactly the middle box of Figure 2. With real devices these two lines would differ a little; if they differ a lot, one side has lost records (sampling or UDP loss from lesson 3.2) or you've misunderstood what each one sees. In that case, find the cause before setting the rule.

## 6. Merging without overlap { #merge }

**Goal.** Cut out **the part only the sensor saw** into a new file, put it next to the core flows, and read them as one set.

```bash
nfdump -R flows/user -w case/user-intra.nf 'src net 10.10.6.0/24 and dst net 10.10.6.0/24'
nfdump -r case/user-intra.nf -I | grep -E '^(Flows|Packets|Bytes):'
```

- `-w case/user-intra.nf`: writes the records that pass the filter to **a new file in nfcapd format** instead of the screen. The original records are carried across unchanged.
- The filter: the left-hand box of Figure 2, both addresses in the user segment.
- `-r … -I`: shows the new file's summary. It should match the first line of section 5.

**(Actual output)**

```text
Flows: 1931
Packets: 393252
Bytes: 392968280
```

Now build the set folder. The core flows are linked rather than copied.

```bash
mkdir -p case/merged
ln -s ../../flows/core case/merged/core
cp case/user-intra.nf case/merged/
nfdump -R case/merged -I | grep -E '^(Flows|Packets|Bytes):'
```

- `mkdir -p case/merged`: creates the set folder.
- `ln -s ../../flows/core case/merged/core`: adds a **symbolic link** pointing at the original core folder. No need to copy 3.3 MB, and the original isn't touched. The path is relative to `case/merged`, where the link lives.
- `cp …`: puts the sensor-only file alongside it.
- `nfdump -R case/merged -I`: given a folder, `-R` reads **all** the files and subfolders in it, following the link into the core folder.

**(Actual output)**

```text
Flows: 105979
Packets: 6475046
Bytes: 6273859853
```

104,048 + 1,931 = 105,979. Packets and bytes also match the core totals (6,081,794 packets, 5,880,891,573 bytes) plus the sensor-only part exactly.

Ask the question from section 4, and lesson 3.5's Wednesday-night question, against this set.

```bash
nfdump -R case/merged -q -N -A srcip,dstip -o 'fmt:%sa %da %fl %pkt %byt' \
  'src ip 10.10.5.12 and src port 445 and dst ip 10.10.6.23'
nfdump -R case/merged -q -t 2026/11/11.21:00:00-2026/11/11.21:15:00 -A srcip,dstport -O flows \
  -o 'fmt:%ts %te %sa %dp %fl %pkt %byt' 'src ip 10.10.6.23 and not dst ip 203.0.113.99 and not port 53'
```

**(Actual output)**

```text
      10.10.5.12       10.10.6.23     5   349228 523748809
```

```text
2026-11-11 21:05:35.491 2026-11-11 21:06:29.653       10.10.6.23    445   255      474    39960
2026-11-11 21:05:11.000 2026-11-11 21:05:32.651       10.10.6.23    389     6      545    29867
```

**Result.** The amount pulled is back to 523,748,809 bytes, the same as reading the core alone, and Wednesday night's sweep (255 records to 445) shows up in a single query. In lesson 3.5 we had to query the two folders separately to see that. We've got **each number counted once, and both views of the network**.

**Interpretation.** This set is "everything the core saw + what only the sensor saw". Whenever you report a number from it, state this rule alongside. And the 89,410 sensor records we left out **weren't thrown away, just not used**. The original `flows/user` is untouched, so you can always cross-check against it if a core record looks doubtful.

## 7. Reducing: filtering versus summarising { #reduce }

**Goal.** Build the incident flows to hand to Legal. Compare two ways of cutting the size down, and decide which is fit to serve as evidence.

### 7.1 Filtering: only the records you need, unchanged { #filter-reduce }

Keep only records involving the incident's addresses (the user PC, the admin PC, the database and the two external addresses). Keep the whole week, because normal behaviour is part of the comparison too. We'll look at the size under each compression method as well.

```bash
H='host 10.10.6.23 or host 10.10.5.12 or host 10.10.1.50 or host 203.0.113.99 or host 198.51.100.150'
nfdump -R case/merged -w case/incident-none.nf "$H"
for z in lzo lz4 bz2; do nfdump -R case/merged -z=$z -w case/incident-$z.nf "$H"; done
ls -l case/incident-*.nf
nfdump -r case/incident-lz4.nf -I | grep -E '^(Flows|Packets|Bytes|First|Last):'
```

- `H=…`: a filter joining the five incident addresses with `or`. A record is kept if either end matches.
- First `nfdump … -w`: written without compression. In this version, `-w` doesn't compress unless you give `-z` (checking section 6's `user-intra.nf` with `-v` showed "not compressed").
- `for z in lzo lz4 bz2`: writes the same content with three compression methods.
- `ls -l`: compares the sizes.
- `-I`: the summary of the incident set. `First` and `Last` are Unix times (seconds since 1970).

**(Actual output)**

```text
-rw-r--r-- 1 root root  311168 Dec 10 04:02 case/incident-bz2.nf
-rw-r--r-- 1 root root  519491 Dec 10 04:02 case/incident-lz4.nf
-rw-r--r-- 1 root root  451701 Dec 10 04:02 case/incident-lzo.nf
-rw-r--r-- 1 root root 1693425 Dec 10 04:02 case/incident-none.nf
Flows: 22279
Packets: 1953576
Bytes: 1886679369
First: 1794181500
Last: 1794754778
```

**Result.** 22,279 of the 105,979 records (about 21%) remain. Uncompressed it's 1.7 MB, with lz4 0.52 MB, with bz2 0.31 MB. Against the whole set (3,470,605 bytes following the link), even lz4 is about a seventh of the size. Converting `First` and `Last` with something like `date -d @1794181500` gives 08:45:00 on 9 November and 23:59:38 on the 15th, KST.

**Interpretation.** The records in the filtered file **don't differ by a single character** from those in the set. Whoever receives it gets the same answers from the same nfdump commands, and can narrow it further if needed. But **anything outside the filter is gone**. For example, the neighbouring PC `10.10.6.15` from lesson 3.5 was part of Wednesday night's events, but its other connections aren't in this file (only its records with the user PC remain). That's why the filter you used must always go along with the file.

### 7.2 Writing summaries: `-a` and `-A` { #aggregate-reduce }

If you want it smaller still, combining an aggregation option with `-w` writes **the aggregated result** to the file. Let's see how much smaller it gets, and what you lose.

```bash
nfdump -R case/merged -a -z=lz4 -w case/conn-a.nf
nfdump -R case/merged -A srcip,dstip,dstport -z=lz4 -w case/pairs-A.nf
for f in conn-a pairs-A; do
  echo "$f size=$(stat -c %s case/$f.nf) records=$(nfdump -r case/$f.nf -q -o 'fmt:%ts' | wc -l) $(nfdump -r case/$f.nf -I | grep '^Flows:')"
done
nfdump -r case/pairs-A.nf -q -n 3 -O bytes -o 'fmt:%ts %te %sa %sp %da %dp %fl %byt'
```

- `-a -w case/conn-a.nf`: writes the result of stitching together pieces with the same 5-tuple (long connections split by timeouts become one line).
- `-A srcip,dstip,dstport -w case/pairs-A.nf`: writes the result grouped by (source, destination, destination port). In effect, the table we viewed on screen in lesson 3.5, saved as a file.
- The loop: prints the file size, the number of records actually in it (`wc -l`) and the `Flows` figure `-I` reports, side by side.
- Last line: prints the three largest lines by bytes from the summary file, including the source port (`%sp`).

**(Actual output)**

```text
conn-a size=3186598 records=103701 Flows: 105979
pairs-A size=1642918 records=52697 Flows: 105979
2026-11-09 01:00:03.000 2026-11-15 01:04:33.126       10.10.1.20  41022       10.10.2.30     22     7    1.1 G
2026-11-14 03:02:17.000 2026-11-14 03:26:45.951       10.10.6.23  57157   198.51.100.150     22    10  529.5 M
2026-11-12 02:40:09.000 2026-11-12 02:51:05.489       10.10.1.50  50594       10.10.5.12    445     5  514.6 M
```

**Result.** Three things stand out.

- **It doesn't shrink as much as you'd think.** `-a` took 105,979 records down to 103,701, only about 2%, because most of this company's connections are short and few were split in the first place. `-A` halved it (52,697), but that's still nowhere near the filtering in section 7.1 (22,279).
- **`Flows` in `-I` isn't the record count.** Both files report `Flows: 105979`, but they actually hold 103,701 and 52,697 records. Each aggregated record stores "how many it merged" (`%fl`), and `-I` shows the sum of those. Anyone receiving a summary file could easily look at `-I` alone and assume "all the original records are in here".
- **Values outside the grouping key lie.** The second line of `pairs-A.nf` groups Saturday's ten SSH sessions into one, and shows the source port as `57157`. As we saw in section 4, the ten connections **all had different ports**: 57157, 57161, 57164 and so on. The source port isn't part of the grouping key (`srcip,dstip,dstport`), so the first record's value is left behind. The backup in the first line also looks like a single six-day connection, just as in lesson 3.5, section 7.

**Interpretation.** Filtering gives **a subset of the original records**; summarising gives **a new table built from them**. Hand over filtered files as evidence. Use summary files only as working copies for analysis, and if one must be handed over, state clearly in its file name and the notes: "summary; grouped by srcip,dstip,dstport; other fields are meaningless". In particular, if you hand over a summary in nfcapd format, the recipient's nfdump will open it **exactly like an ordinary flow file**. From the outside, you can't tell the difference.

## 8. Handing over: verification and notes { #handover }

**Goal.** Confirm the file you're handing over is intact, and leave hashes and notes so you can later answer "is this the same file as back then?"

### 8.1 Checking the file: `-v` { #verify }

```bash
nfdump -v case/incident-lz4.nf | grep -E '^(Version|Created)|Records'
```

- `-v`: reads the file header and data blocks to the end to confirm **the structure is intact**, and reports the format and compression method.

**(Actual output)**

```text
Version    : 2 - lz4 compressed
Created    : 2026-12-10 04:02:50
Created by : nfdump
Records       : 22281
```

You can see the format (version 2), compression (lz4), the program that created it (nfdump; original files from a collector show nfpcapd or nfcapd) and the creation time. `Records` is 22,281, two more than the 22,279 flows, which looks to be because the file also holds internal records such as the summary alongside the flows. `Created` is **when the file was made**, not when the flows happened. And that value leads straight into the trap in the next section.

### 8.2 File hashes and content hashes { #hashes }

First, hash the file as it is; then make the file a second time with the same command and compare.

```bash
cd case
sha256sum incident-lz4.nf user-intra.nf
nfdump -R merged -z=lz4 -w incident-again.nf 'host 10.10.6.23 or host 10.10.5.12 or host 10.10.1.50 or host 203.0.113.99 or host 198.51.100.150'
sha256sum incident-lz4.nf incident-again.nf | cut -c1-16
cmp incident-lz4.nf incident-again.nf
```

- `sha256sum`: the SHA-256 hash of the files to be handed over.
- Second command: makes another file from **the same input with the same filter** as section 7.1.
- `cut -c1-16`: shows only the first 16 characters of each hash, to make comparison easier.
- `cmp`: reports where two files first differ.

**(Actual output)** (first 16 characters of each hash)

```text
d96e75a6e270d546…  incident-lz4.nf
e33a826560bdea79…  user-intra.nf
d96e75a6e270d546
5393f40c355a5b50
incident-lz4.nf incident-again.nf differ: char 9, line 1
```

Same input, same command, **different hash**. They differ from the ninth byte, i.e. in the file header, because information such as the creation time (the `Created` from section 8.1) goes into the header. So a file hash can show that "**this file** hasn't changed since it was handed over", but it can't be used to show that "rebuilding it from the same source in the same way gives the same hash". If you follow this lab yourself, your hashes will differ from the ones above.

To check reproducibility, record a **content hash** as well: export the records as text in a fixed format and hash that.

```bash
for f in incident-lz4.nf incident-again.nf; do
  TZ=UTC nfdump -r $f -q -N -o 'fmt:%ts|%te|%pr|%sa|%sp|%da|%dp|%flg|%pkt|%byt' | sha256sum | cut -c1-16
done
nfdump -r incident-lz4.nf -q -N -o 'fmt:%ts|%te|%pr|%sa|%sp|%da|%dp|%flg|%pkt|%byt' | sha256sum | cut -c1-16
```

- `TZ=UTC`: exports times **fixed to UTC**. We'll see why in the result.
- `-q -N -o 'fmt:…'`: no headers, numbers not shortened, one record per line with start, end, protocol, addresses, ports, flags, packets and bytes joined by `|`.
- `| sha256sum`: hashes the whole of that text.
- Last line: the same thing without `TZ=UTC`, i.e. in the shell's `Asia/Seoul`.

**(Actual output)**

```text
a8e738c8b9de0055
a8e738c8b9de0055
7c493ab3c39cf828
```

**Result.** The two files' **content hashes match**: the creation times in the headers differ, but the records inside are identical. Yet export the same file in a different time zone and the content hash changes, because the printed times change. So a content hash is only meaningful alongside **which nfdump version, which output format and which time zone** were used to export it. Fix the time zone to UTC, whatever the incident's location, and the recipient gets the same value wherever they are.

### 8.3 Checking for time gaps and consolidating by time { #time-gaps }

**Goal.** Before handing over, do two more things: check whether there are **times with no records** in the originals, and consolidate into **one file per day** so the recipient can work with it easily.

**Finding empty times.** A collector creates one file per interval (five minutes here), so wherever the times in the file names don't run on continuously, there's an empty stretch. The script below reads only the file names and finds the missing slots.

??? note "gaps.py (finding empty times from nfcapd file names)"
    ```python
    # Find missing 5-minute slots from nfcapd file names (nfcapd.YYYYMMDDhhmm) and group them into runs. Usage: python3 gaps.py <folder> [minutes]
    import os, sys
    from datetime import datetime, timedelta
    root, step = sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 5
    names = sorted(f for d, _, fs in os.walk(root) for f in fs if f.startswith('nfcapd.') and f[7:].isdigit())
    ts = [datetime.strptime(n[7:], '%Y%m%d%H%M') for n in names]
    print(f'files: {len(ts)}  first: {ts[0]:%Y-%m-%d %H:%M}  last: {ts[-1]:%Y-%m-%d %H:%M}  (file-name time, UTC)')
    d = timedelta(minutes=step)
    for a, b in zip(ts, ts[1:]):
        if b - a > d:
            n = int((b - a) / d) - 1
            print(f'gap: {a + d:%Y-%m-%d %H:%M} .. {b - d:%Y-%m-%d %H:%M}  ({n} files missing)')
    ```

```bash
python3 gaps.py flows/core > case/gaps.txt
head -4 case/gaps.txt; tail -2 case/gaps.txt; grep -c gap case/gaps.txt
```

**(Actual output)**

```text
files: 1899  first: 2026-11-08 15:00  last: 2026-11-15 14:55  (file-name time, UTC)
gap: 2026-11-08 15:05 .. 2026-11-08 15:05  (1 files missing)
gap: 2026-11-08 15:15 .. 2026-11-08 15:15  (1 files missing)
gap: 2026-11-08 15:25 .. 2026-11-08 15:25  (1 files missing)
…
gap: 2026-11-09 22:45 .. 2026-11-09 22:45  (1 files missing)
gap: 2026-11-09 23:10 .. 2026-11-09 23:10  (1 files missing)
68
```

A week should have 2,016 five-minute files, but there are 1,899: **117 slots are empty**, in 68 runs. The file names are UTC; converted to KST, every empty slot falls **between 00:05 and 08:30 on Monday or between 18:45 on Monday and 08:25 on Tuesday**, that is, only in the nights and early mornings of the first two days. From 10:14 on Tuesday there are none at all. That's because the beacon from lesson 3.4 started making a connection every 60 seconds, so every five-minute slot got records. It's an example of how even the pattern of empty times can be a trace of the incident.

**An empty file isn't the same as a missing file.** These originals were made by converting a pcap with `nfpcapd`, so **no file was created for five minutes with no packets**. A live `nfcapd` behaves differently, though. When I ran one for just over three minutes at one-minute intervals (`-t 60`) without sending it anything, it dutifully created a **file with zero flows** (209 bytes) every minute (actual output). So in a live collector's folder, a slot where **the file itself is missing** is more likely to mean **"the collector wasn't running"** than "there was no traffic at that time". When I killed that collector with `timeout`, the last slot was left behind under the name `nfcapd.current.<process ID>`. A file like that is also a clue that the collector didn't shut down cleanly. To sum up:

| What the folder shows | Live `nfcapd` | `nfpcapd` converting a pcap |
| --- | --- | --- |
| A file with zero flows | The collector ran but received nothing (the device didn't send, or the path was broken) | Not created |
| No file | The collector may have stopped | No packets in the pcap at that time (check the sensor's records to see whether capture itself stopped) |

Either way, the recipient needs to know about empty times. Note them in the record in section 8.4.

**Consolidating by day.** One file per day is easier to work with than thousands of five-minute files. But remember that the collector's date folders are **in UTC**.

```bash
nfdump -R flows/core -t 2026/11/12.00:00:00-2026/11/13.00:00:00 -w case/core-20261112-kst.nf
nfdump -r case/core-20261112-kst.nf -I | grep -E '^(Flows|First|Last):'
nfdump -R flows/core/2026/11/12 -I | grep -E '^(Flows|First|Last):'
```

- First line: with `TZ=Asia/Seoul` (section 1), `-t` means **Thursday in KST**. The records in that window are written to one new file.
- Third line: for comparison, summarises the collector's `2026/11/12` folder, that is, **the 12th in UTC**.

**(Actual output)**

```text
Flows: 20047
First: 1794409200
Last: 1794495600
Flows: 20078
First: 1794441540
Last: 1794527984
```

Both are "12 November", yet the record counts differ and the start times are nearly nine hours (32,400 seconds) apart. Hand over the folder as it is and the recipient misses 00:00 to 09:00 on Thursday KST and gets 00:00 to 09:00 on Friday instead. Early Thursday was exactly the heart of this incident (lesson 3.5). So when consolidating, cut with `-t` by **the local day at the incident site**, and put the time zone in the file name (`-kst`). And as we saw in lesson 3.3, `-t` keeps only records that **start and end inside** the window, so a long connection that spans midnight may not end up in any day's file. If long connections matter to the incident, make a separate file with a generous window either side.

### 8.4 Notes to hand over with it { #manifest }

Hand over only the file and the recipient can't tell "what this is part of". Send a text file containing the following along with it. The values are the ones from this run.

```text
Incident flow set (hypothetical case)
- File: incident-lz4.nf (nfcapd format version 2, lz4 compressed, structure checked with nfdump -v)
- Sources: flows/core (core switch, converted with nfpcapd, file names in UTC)
           flows/user (user-segment sensor), only records with both addresses in 10.10.6.0/24
- Provenance rule: records crossing segments from core only; within the user segment from user only (section 6)
- Filter: host 10.10.6.23 or host 10.10.5.12 or host 10.10.1.50
          or host 203.0.113.99 or host 198.51.100.150 (no time limit)
- Counts: 22,279 flows / 1,953,576 packets / 1,886,679,369 bytes
- Period: 2026-11-09 08:45:00 to 2026-11-15 23:59:38 KST
- Tool: nfdump 1.7.3 (Ubuntu 24.04 package)
- File SHA-256: d96e75a6e270d546... (changes if the file is rebuilt)
- Content SHA-256: a8e738c8b9de0055... (TZ=UTC, -q -N,
  fmt:%ts|%te|%pr|%sa|%sp|%da|%dp|%flg|%pkt|%byt)
- Known gaps: connections within any segment other than the user segment (e.g. server to server) are seen by neither point
- Empty times: 1,899 of 2,016 five-minute core files. The 117 missing slots are Mon 00:05-08:30 and Mon 18:45-Tue 08:25 (KST)
  pcap conversion, so this means no packets at those times (whether capture stopped needs checking in the sensor's records, section 8.3)
```

- **Sources and provenance rule**: say how the numbers were counted, so the recipient doesn't hit the doubling problem again when comparing with other data.
- **Filter**: says what **isn't** there. As we saw in section 7.1, records outside the filter are absent.
- **Two hashes**: the file hash checks nothing changed in transit; the content hash checks the records are the same.
- **Known gaps**: as learnt in lesson 3.5, section 9, write down what wasn't visible. At this company, nobody sees connections within the server segment (for example, between the database and the intranet web server).

## 9. 2026 supplement { #updates-2026 }

- **[Caution] Opening flow files from someone else** (checked: 2026-12-09). nfdump 1.7.9, released in September 2026, fixed security problems not only in the collectors but in **the code that reads files**: out-of-bounds reads when parsing legacy (v1) file headers, and a malformed block causing an endless loop that floods the log, among others. nfcapd files from another organisation or a client are untrusted input, so open them with a fixed version (in practice 1.7.10) or in an isolated analysis environment. The Ubuntu 24.04 package in this working environment is 1.7.3. [nfdump Releases](https://github.com/phaag/nfdump/releases), [ChangeLog](https://github.com/phaag/nfdump/blob/master/ChangeLog).
- **[Supplement] zstd compression and the recipient's build** (checked: 2026-12-09). nfdump gained zstd compression (`-z=zstd`) in 2023, and the latest manual lets you pick a compression level (`:level`) for lz4 and zstd. But in this working environment's 1.7.3 package, `-z=zstd` was rejected with "ZSTD compression not enabled" (run directly). Support depends on how it was built, so write files you hand over **in a format the recipient can definitely unpack** (lz4 or bz2, as in this lab), and note the compression method. [nfdump(1) manual](https://github.com/phaag/nfdump/blob/master/man/nfdump.1).
- **[Changed] `-M` folder lists can be abbreviated with `@`** (checked: 2026-12-09). From 1.7.4, ending a path with `@`, as in `-M /flows/sites@`, expands to every subfolder under it. Handy with many sites, but **newly created folders are pulled in automatically**, so record which folders were read. The manual still classes `-M` as a legacy feature. [nfdump(1) manual](https://github.com/phaag/nfdump/blob/master/man/nfdump.1), [ChangeLog](https://github.com/phaag/nfdump/blob/master/ChangeLog).
- **[Supplement] Handing over to people who don't use nfdump** (checked: 2026-12-09). From 1.7.5 there's csv output with selectable fields and ndjson (JSON with one record per line), which makes handing data to spreadsheets or other analysis tools easier. But as we saw in [lesson 3.3](nfcapd-nfdump.md#updates-2026), csv and json times carry no time zone, so be sure to note in the section 8.4 notes **which time zone they were exported in**.

## 10. Summary { #summary }

- `-M dir1:dir2 -R .` reads several collection points in one go. A file missing on one side produces an error and is skipped, so check the error output.
- Merge collection points with overlapping views as they are and **the same connection is counted twice**: in this lab the exfiltrated amount came out exactly doubled. Always check a merged result against each source read on its own.
- Duplicate records from real devices aren't identical, so deleting identical lines won't remove them. **Set a provenance rule based on what each point sees**, then cut out the matching parts with `-w` and merge those.
- Merged records may carry no trace of where they came from (`%ra` was `0.0.0.0`). Keep provenance through folders, file names and notes.
- Reduce by **filtering** (a subset of the original records). Files summarised with `-a`/`-A` don't shrink as much as you'd expect, report a `-I` count that differs from the number of records, and show values in ungrouped fields as if they were facts.
- Find empty times from the times in the file names (in a live collector, a missing file suggests the collector stopped), and when consolidating by day, cut with `-t` by the local day at the incident site rather than by the UTC date folders.
- When handing over, check with `-v`, record both a **file hash** (unchanged in transit) and a **UTC-fixed content hash** (same records), and note the sources, provenance rule, filter, counts, period, tool version and gaps.

## Review questions { #review }

**Question 1. (Merged figures)** A colleague counted the bytes of Saturday's outbound SSH with `nfdump -M flows/core:user -R .` and drafted a report saying "about 1.06 GB was exfiltrated". What's wrong, and how can you check?

??? success "Answer and explanation"
    A connection from a user PC to the internet is recorded by **both the user-segment sensor and the core switch**, so it was counted twice. The real figure is half that: 529,485,984 bytes (about 0.53 GB). To check, ask the same question of `flows/core` alone and of `flows/user` alone. If they give the same value and the merged figure is double, it's duplication. More fundamentally, recount using a set built with a provenance rule based on what each point sees, as in section 5.

**Question 2. (Provenance rule)** In section 6 the overlapping records (those with only one end in the user segment) were taken from the core and the sensor's copies weren't used. Could you use the sensor's instead? What should you consider?

??? success "Answer and explanation"
    As long as the rule is consistent, using the sensor's records still counts each number once. What to weigh up is **the basis for comparison** and **the quality of the records**. The core sees every segment's external connections in the same way (same device, same timeouts, same sampling), so user-segment connections can be compared with server-segment connections on the same terms. On the other hand, if the sensor sees every packet without sampling while the core samples, the sensor might be the better choice for accurate volumes. Either way, write down why you chose it.

**Question 3. (`-q` and line counts)** Why did section 5 read the `Summary` line instead of counting lines with `-q … | wc -l`?

??? success "Answer and explanation"
    When nothing matches, nfdump still prints one line, "No matching flows", even with `-q`. So `wc -l` counts **1**, not 0. I actually hit this while working on the lab: I got the wrong figure "the core has 1 record within the user segment", and on inspection it was that line. The summary line shows zero as zero, and gives bytes and packets as well, which makes it better for comparisons.

**Question 4. (Summary files)** Someone hands you a file made with `-A srcip,dstip,dstport -w` and calls it "the original flows". `nfdump -I` shows the same `Flows` figure as the original. How can you spot that it isn't the original, and what mistakes could you make if you used it as is?

??? success "Answer and explanation"
    `Flows` in `-I` is the sum of the "merged count" (`%fl`) stored in each record, so a summary file reports the same figure as the original. Count the **actual records** instead (`-q -o 'fmt:%ts' | wc -l`). If there are far fewer than the original and many records have a `%fl` above 1, it's a summary file. Used as is, you'd read values from ungrouped fields as facts. In this lab, the ten SSH sessions all appeared to use source port 57157, and the backup looked like a connection held open for six days. The times (`%ts`, `%te`) are "first and last seen", not the start and end of a single connection.

**Question 5. (Hashes)** The recipient of `incident-lz4.nf` gets in touch: the hash of a file they rebuilt from the same source with the same command doesn't match yours. Has the evidence changed?

??? success "Answer and explanation"
    You can't tell from that alone. The header of an nfcapd-format file contains information such as the creation time, so **the file hash changes every time**, even with the same input and command (checked directly in section 8.2). Check two things. First, does the hash of the file they received match the **file hash** you recorded when handing it over (it didn't change in transit)? Second, do the two files' **content hashes**, computed under the same conditions (`TZ=UTC`, the same `-o` format, the same nfdump version), match (they hold the same records)? If both match, the evidence hasn't changed.

**Question 6. (Recording gaps)** The notes in section 8.4 include "Known gaps: connections within any segment other than the user segment are seen by neither point". Why is that line needed? Explain with reference to the case in lesson 3.5.

??? success "Answer and explanation"
    It stops the recipient reading "not in this set" as "didn't happen". In lesson 3.5, the sweep and the access to a neighbouring PC inside the user segment were completely absent from the core flows, and we only found them because there was a sensor. Likewise, this company has no sensor watching inside the server segment `10.10.1.0/24`, so if data had moved from the database to the intranet web server, for example, it wouldn't appear anywhere in this set. Recording the gap makes it clear that that part **has to be checked with other evidence**, such as the servers' logs.

## References { #references }

- Tools used in the working environment: nfdump 1.7.3 (Ubuntu 24.04 package, built without zstd) and GNU coreutils (`sha256sum`, `cmp`, `uniq`, `wc`, `stat`). Output was produced on 2026-12-09.
- nfdump, [nfdump(1) v1.7.3 manual](https://github.com/phaag/nfdump/tree/v1.7.3/man) (`-M`, `-w`, `-z`, `-v`), [nfdump(1) latest manual](https://github.com/phaag/nfdump/blob/master/man/nfdump.1) (`@` folder lists, `-z=zstd[:level]`). Checked: 2026-12-09.
- nfdump, [ChangeLog](https://github.com/phaag/nfdump/blob/master/ChangeLog) (zstd added 2023-05, `@` for `-M` 2023-10, file-reading security fixes 2026-07), [Releases](https://github.com/phaag/nfdump/releases) (1.7.9, 1.7.10). Checked: 2026-12-09.
- In this series: [lesson 1.11, section 4](../part-1/network-evidence-acquisition.md#log-handling) (hashes, read-only, working copies), [lesson 3.2](netflow-collection-and-limits.md#duplicates) (duplicates), [lesson 3.3](nfcapd-nfdump.md) (files and options), [lesson 3.4](lab-visual-flow-analysis.md) (practice data), [lesson 3.5](lab-lateral-movement.md) (lateral movement and collection-point gaps).

!!! note "About this page"
    A personal study note, rewritten in my own words from several learning resources. The practice data and command examples are my own, created and run by me, and the scenario and addresses are hypothetical.
