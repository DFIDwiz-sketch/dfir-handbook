---
title: "3.4 — Lab Guide: Loading a Week of Flows into Elasticsearch and Skimming Them Visually"
tags:
  - training
  - network-forensics
  - netflow
  - elasticsearch
  - lab
---

# 3.4 — Lab Guide: Loading a Week of Flows into Elasticsearch and Skimming Them Visually { #lab-visual-flow-analysis }

!!! abstract "Scope of this lesson"
    - Building a week of practice flows, extracting them with nfdump and loading them into **Elasticsearch** (with a short loader script of my own)
    - [Caution] after loading, **check counts and totals against the source**
    - [Caution] ES|QL buckets dates in UTC by default; use `SET time_zone` to match the day as it was lived on site (tested directly)
    - Learning "what normal looks like" from charts first, then finding what departs from it
    - Picking out always-on conversations (beacon candidates), first-seen destinations, rare ports and overnight internal movement with queries
    - What to watch for when doing the same in Kibana, and the leads to hand on to the next lesson (3.5)

!!! note "Lab environment and notation"
    **(Actual output)** was produced in this environment (Ubuntu 24.04) on 2026-12-09, using nfdump and nfpcapd 1.7.3, **Elasticsearch 9.4.3** (single node, from the official Docker image) and the Python 3 standard library. **I couldn't run Kibana in this environment** (the request to download its image was refused). So the charts were drawn from ES|QL results with matplotlib 3.11, and the Kibana notes in section 10 are based on the official documentation (checked 2026-12-09). The practice data is a new week at a hypothetical company built for this lesson, and the whole scenario is **(Hypothetical)**.

## 0. Lab overview { #overview }

**Goal.** Load a week of flows into a search engine, skim them as tables of numbers and as charts, and pull out **three or four leads to investigate**. We won't reach conclusions yet; we'll take the leads into lesson 3.5 to trace internal movement.

**Why it matters.** The nfdump from lesson 3.3 is strong when the question is clear. But when the question is vague, like "is anything odd in this company's week?", charts are faster. The human eye spots what sticks out in a hundred bars far faster than in a hundred rows of a table. And to read a chart, you first need to know **what normal looks like**; if you don't know normal, you don't know what sticks out.

**Approach.** We'll go in this order.

**Figure 1. The flow of this lab**

```mermaid
flowchart TD
    A["Build the practice pcap<br/>mk34.py"] --> B["Flow files<br/>nfpcapd → flows/core"]
    B --> C["Extract with nfdump<br/>fmt: output"]
    C --> D["Load into Elasticsearch<br/>nf2es.py"]
    D --> E["Did it all arrive?<br/>compare with nfdump -I"]
    E --> F["Ask with ES|QL<br/>per day and hour, always-on conversations, new destinations"]
    F --> G["Look at the charts<br/>normal shape and what sticks out"]
    G --> H["Collect the leads<br/>on to lesson 3.5"]
```

**What to look for:** on the way from top to bottom, the data changes shape three times (pcap → nfcapd files → Elasticsearch documents). Each change is a chance for **something to be lost or altered**, so at step E we check against the source. And we confirm things in numbers at F before looking at the charts at G. Charts catch the eye, but the numbers are what the charts rest on.

## 1. Preparation: building a week of practice data { #prepare }

**(Hypothetical)** A company of about 20 staff. User PCs are on `10.10.6.0/24`, two admin PCs on `10.10.5.0/24`, servers (domain controller `.10`, file server `.20`, intranet web `.40`, database `.50`) on `10.10.1.0/24`, and a backup server at `10.10.2.30`. Routing between segments and out to the internet is done by the **core switch**, which exports flows. The user segment also has a separate **sensor** (used in lessons 3.5 and 3.6). The period is midnight on Monday 9 November 2026 to the end of Sunday 15 November (KST).

The data is built with `pcapw.py` from lesson 3.3 and the `mk34.py` below.

??? note "mk34.py (generator for a week of practice pcap; needs pcapw.py from lesson 3.3)"
    ```python
    # Lessons 3.4-3.6 practice data: one week, 2026-11-09 (Mon) 00:00 KST .. 2026-11-16 00:00 KST (hypothetical).
    # Writes two pcaps: what the core switch routes (between segments and to the internet)
    # and what a sensor on the user segment (10.10.6.0/24) sees.
    import sys, random
    from pcapw import W
    random.seed(34)
    core_out, user_out = sys.argv[1], sys.argv[2]
    W0 = 1794150000.0                       # 2026-11-08 15:00 UTC = 2026-11-09 00:00 KST
    DAY = 86400.0
    def at(d, h, m=0, s=0.0): return W0 + d*DAY + h*3600 + m*60 + s      # d = 0 (Mon) .. 6 (Sun), KST
    MSS = 1460
    PCS = ['10.10.6.%d' % i for i in range(11, 31)]
    ADM = ['10.10.5.11', '10.10.5.12']
    DC, FS, WEB, DB = '10.10.1.10', '10.10.1.20', '10.10.1.40', '10.10.1.50'
    BK, PRN = '10.10.2.30', '10.10.6.250'
    FWD, NTP, UPD = '192.0.2.53', '192.0.2.123', '203.0.113.200'
    SAAS = ['203.0.113.25', '203.0.113.60', '203.0.113.61'] + ['198.51.100.%d' % i for i in range(10, 31)]
    P = []
    def add(t, *a): P.append((t,) + a)
    port = {}
    def eph(h):
        port[h] = port.get(h, random.randint(49200, 52000)) + random.randint(1, 4)
        if port[h] > 65000: port[h] = 49200
        return port[h]
    def tcp(t, c, s, sp, up=0, down=0, dur=0.2, rtt=0.004, cp=None):
        cp = cp or eph(c)
        add(t, c, s, 6, cp, sp, 0x02, 0); add(t+rtt, s, c, 6, sp, cp, 0x12, 0); add(t+rtt*1.5, c, s, 6, cp, sp, 0x10, 0)
        t0 = t + rtt*2; segs = []
        n_up = -(-up // MSS) if up else 0; n_dn = -(-down // MSS) if down else 0
        for i in range(n_up): segs.append(('c', MSS if i < n_up-1 else up - MSS*(n_up-1)))
        for i in range(n_dn): segs.append(('s', MSS if i < n_dn-1 else down - MSS*(n_dn-1)))
        step = dur / max(len(segs), 1); k = 0
        for i, (d, n) in enumerate(segs):
            tt = t0 + i*step; k += 1
            if d == 'c':
                add(tt, c, s, 6, cp, sp, 0x18, n)
                if k % 2 == 0: add(tt + rtt/2, s, c, 6, sp, cp, 0x10, 0)
            else:
                add(tt, s, c, 6, sp, cp, 0x18, n)
                if k % 2 == 0: add(tt + rtt/2, c, s, 6, cp, sp, 0x10, 0)
        te = t0 + dur
        add(te, c, s, 6, cp, sp, 0x11, 0); add(te+rtt/2, s, c, 6, sp, cp, 0x11, 0); add(te+rtt, c, s, 6, cp, sp, 0x10, 0)
        return te
    def interactive(t, c, s, sp, minutes, rtt=0.003):
        """RDP-like session: small client input, larger screen updates, roughly every second."""
        cp = eph(c)
        add(t, c, s, 6, cp, sp, 0x02, 0); add(t+rtt, s, c, 6, sp, cp, 0x12, 0); add(t+rtt*1.5, c, s, 6, cp, sp, 0x10, 0)
        te = t + minutes*60; t += 0.5
        while t < te:
            add(t, c, s, 6, cp, sp, 0x18, random.randint(40, 160))
            add(t+rtt, s, c, 6, sp, cp, 0x18, random.choice([120, 400, 900, 1400]))
            t += random.uniform(0.6, 2.4)
        add(te, c, s, 6, cp, sp, 0x11, 0); add(te+rtt/2, s, c, 6, sp, cp, 0x11, 0); add(te+rtt, c, s, 6, cp, sp, 0x10, 0)
        return te
    def dns(t, c, srv):
        cp = eph(c); add(t, c, srv, 17, cp, 53, 0, random.randint(28, 45)); add(t+0.002, srv, c, 17, 53, cp, 0, random.randint(60, 220))
    def user_day(pc, d, start, end, rate):
        tcp(start, pc, DC, 88, 1400, 1600, 0.05); tcp(start+0.2, pc, DC, 389, 900, 3200, 0.1); tcp(start+0.5, pc, DC, 445, 2500, 6000, 0.3)
        t = start + 5
        while t < end:
            if at(d, 12) < t < at(d, 13) and random.random() < 0.6: t += random.uniform(60, 300); continue
            r = random.random()
            if r < 0.70:
                dns(t, pc, DC); tcp(t+0.01, pc, random.choice(SAAS), 443, random.randint(600, 4000), random.choice([random.randint(2000, 60000), random.randint(60000, 400000)]), random.uniform(0.2, 3))
            elif r < 0.85: tcp(t, pc, FS, 445, random.randint(800, 30000), random.randint(2000, 300000), random.uniform(0.1, 2))
            elif r < 0.93: tcp(t, pc, WEB, 443, random.randint(500, 3000), random.randint(3000, 120000), random.uniform(0.1, 1))
            elif r < 0.97: tcp(t, pc, PRN, 9100, random.randint(30000, 900000), 0, random.uniform(0.5, 4))
            else: tcp(t, pc, DC, 389, 700, random.randint(1000, 8000), 0.05)
            t += random.expovariate(1/rate)
    def build_day(d):
        weekday = d < 5
        if weekday:
            for pc in PCS: user_day(pc, d, at(d, 8, random.randint(35, 59), random.uniform(0, 59)), at(d, 18, random.randint(0, 45)), 150)
            for a in ADM:
                user_day(a, d, at(d, 8, random.randint(45, 59)), at(d, 18, random.randint(0, 30)), 300)
                for _ in range(random.randint(2, 4)):
                    t = at(d, random.randint(9, 16), random.randint(0, 59)); srv = random.choice([DC, FS, WEB, DB])
                    tcp(t, a, srv, 445, random.randint(3000, 20000), random.randint(5000, 80000), random.uniform(0.2, 1.5))
                    interactive(t + 5, a, srv, 3389, random.randint(4, 20))
            for pc in PCS[:8]:
                t = at(d, 3, random.randint(0, 19), random.uniform(0, 59)); dns(t, pc, DC)
                tcp(t+0.02, pc, UPD, 443, 2200, random.randint(1_000_000, 4_000_000), random.uniform(3, 12))
        elif d == 5:
            for pc in random.sample(PCS, 3): user_day(pc, d, at(d, 10, random.randint(0, 30)), at(d, 14, random.randint(0, 30)), 200)
        t = at(d, 0)
        while t < at(d, 24):
            dns(t, DC, FWD); t += random.expovariate(1/(40 if (weekday and at(d, 9) < t < at(d, 18)) else 400))
        for h in range(24):
            add(at(d, h, 0, 5), DC, NTP, 17, 123, 123, 0, 48); add(at(d, h, 0, 5.03), NTP, DC, 17, 123, 123, 0, 48)
        tcp(at(d, 1, 0, 3.0), FS, BK, 22, random.randint(140_000_000, 160_000_000), 400_000, random.uniform(240, 300), cp=41022)
    # ---------------- the incident (hypothetical) ----------------
    X, A2 = '10.10.6.23', '10.10.5.12'
    C2, EXF = '203.0.113.99', '198.51.100.150'
    def incident(d):
        if d >= 1:   # beacon every ~60 s from Tue 10:14:22
            t = at(1, 10, 14, 22.0) if d == 1 else at(d, 0, 0, random.uniform(0, 60))
            while t < at(d, 24):
                if random.random() < 0.03: tcp(t, X, C2, 443, random.randint(1500, 30000), random.randint(4000, 60000), random.uniform(0.5, 3), rtt=0.12)
                else: tcp(t, X, C2, 443, random.randint(200, 400), random.randint(150, 600), random.uniform(0.2, 0.5), rtt=0.12)
                t += random.uniform(54, 66)
        if d == 2:   # Wed 21:05 discovery from X
            t = at(2, 21, 5, 11.0)
            for _ in range(6): t = tcp(t, X, DC, 389, random.randint(800, 2000), random.randint(80_000, 400_000), random.uniform(0.5, 2)) + random.uniform(1, 4)
            for i in range(1, 255):
                h = '10.10.6.%d' % i
                if h == X: continue
                sp = eph(X); add(t, X, h, 6, sp, 445, 0x02, 0)
                if h in PCS or h in (PRN,): add(t+0.0008, h, X, 6, 445, sp, 0x14 if h == PRN else 0x12, 0)
                t += 0.05
            tcp(t + 30, X, '10.10.6.15', 445, 12_000, 450_000, 3.0)
            tcp(t + 40, X, FS, 445, 9_000, 120_000, 1.5)
        if d == 3:   # Thu 02:03 RDP to an admin workstation, then on to servers
            t = at(3, 2, 3, 41.0); interactive(t, X, A2, 3389, 92)
            t = at(3, 2, 11, 2.0)
            for srv in (DC, FS, WEB, DB): t = tcp(t, A2, srv, 445, random.randint(4000, 9000), random.randint(8000, 40000), random.uniform(0.3, 1)) + random.uniform(5, 15)
            interactive(at(3, 2, 15, 30.0), A2, DB, 3389, 50)
            t = at(3, 2, 40, 9.0)
            for i in range(5): t = tcp(t, DB, A2, 445, random.randint(95_000_000, 105_000_000), random.randint(300_000, 600_000), random.uniform(90, 140)) + random.uniform(4, 10)
            t = at(3, 3, 20, 44.0)
            for i in range(5): t = tcp(t, X, A2, 445, random.randint(20_000, 50_000), random.randint(95_000_000, 105_000_000), random.uniform(60, 100)) + random.uniform(3, 8)
        if d == 5:   # Sat 03:02 outbound SSH
            t = at(5, 3, 2, 17.0)
            for i in range(10): t = tcp(t, X, EXF, 22, random.randint(48_000_000, 56_000_000), random.randint(200_000, 400_000), random.uniform(80, 130), rtt=0.15) + random.uniform(20, 60)
    def same24(a, b): return a.rsplit('.', 1)[0] == b.rsplit('.', 1)[0]
    def internal(a): return a.startswith('10.10.')
    wc, wu = W(core_out), W(user_out)
    spill = []; nc = nu = 0
    for d in range(7):
        P = spill; build_day(d); incident(d)
        P.sort(key=lambda p: p[0]); end = at(d, 24)
        cut = next((i for i, p in enumerate(P) if p[0] >= end), len(P)) if d < 6 else len(P)
        for p in P[:cut]:
            s, dd = p[1], p[2]
            if not (internal(s) and internal(dd) and same24(s, dd)): wc.pkt(*p); nc += 1
            if s.startswith('10.10.6.') or dd.startswith('10.10.6.'): wu.pkt(*p); nu += 1
        spill = P[cut:]
    wc.close(); wu.close(); print(nc, nu)
    ```

    The incident is written out in the script, so I'd suggest following the lesson first and opening it afterwards.

```bash
python3 mk34.py core.pcap user.pcap
mkdir -p flows/core flows/user
TZ=UTC nfpcapd -r core.pcap -w flows/core -S 1 -t 300 -z=lz4
TZ=UTC nfpcapd -r user.pcap -w flows/user -S 1 -t 300 -z=lz4
nfdump -R flows/core -I
```

- `mk34.py core.pcap user.pcap`: writes the packets the core switch sees and the packets the user-segment sensor sees, separately. Packets between hosts in the same /24 don't pass through the core switch, so they're left out of `core.pcap` (lesson 3.2, section 2.1).
- `nfpcapd … -S 1 -t 300`: as in lesson 3.3, creates five-minute files in date directories. This lesson uses only `flows/core`.
- `nfdump -R flows/core -I`: summarises what's there and how much. These numbers are the baseline for section 4.

**(Actual output)** (the output of `mk34.py` and part of `-I`)

```text
6081794 4663873
Flows: 104048
Packets: 6081794
Bytes: 5880891573
First: 1794150000
Last: 1794754778
```

The 6,081,794 packets on the core side became 104,048 flows, about 5.9 GB. `First` is midnight on 9 November KST and `Last` is 23:59:38 on the 15th.

## 2. Starting Elasticsearch { #elasticsearch }

```bash
docker run -d --name es -p 9200:9200 \
  -e discovery.type=single-node -e xpack.security.enabled=false \
  -e ES_JAVA_OPTS="-Xms2g -Xmx2g" elasticsearch:9.4.3
curl -s localhost:9200 | grep '"number"'
```

- `discovery.type=single-node`: runs as a single standalone node.
- `xpack.security.enabled=false`: turns off login and encryption. Do this **only on a lab machine you use alone**. In an environment that handles real evidence, keep authentication and TLS switched on.
- `ES_JAVA_OPTS="-Xms2g -Xmx2g"`: sets memory to 2 GB, which is plenty for this data.

**(Actual output)**

```text
    "number" : "9.4.3",
```

## 3. Loading flows as documents { #load }

Elasticsearch can't read nfcapd files directly. So we extract the fields we need as text with nfdump, turn each line into a document (JSON) with a short Python script, and load them in bulk.

??? note "nf2es.py (practice loader that puts nfdump output into Elasticsearch)"
    ```python
    # Load nfdump records into Elasticsearch (bulk API). Usage: python3 nf2es.py <nfcapd dir> <index> <observer name>
    import subprocess, sys, json, urllib.request, os
    src, index, observer = sys.argv[1], sys.argv[2], sys.argv[3]
    ES = os.environ.get('ES', 'http://localhost:9200')
    def req(method, path, body=None, ctype='application/json'):
        r = urllib.request.Request(ES + path, data=body, method=method, headers={'Content-Type': ctype})
        with urllib.request.urlopen(r) as resp: return json.load(resp)
    mapping = {"mappings": {"properties": {
        "@timestamp": {"type": "date"}, "event.end": {"type": "date"},
        "source.ip": {"type": "ip"}, "destination.ip": {"type": "ip"},
        "source.port": {"type": "integer"}, "destination.port": {"type": "integer"},
        "network.transport": {"type": "keyword"}, "tcp.flags": {"type": "keyword"},
        "network.packets": {"type": "long"}, "network.bytes": {"type": "long"},
        "observer.name": {"type": "keyword"}}}}
    req('PUT', '/' + index, json.dumps(mapping).encode())
    fmt = 'fmt:%ts|%te|%pr|%sa|%da|%sp|%dp|%flg|%pkt|%byt'
    p = subprocess.run(['nfdump', '-R', src, '-q', '-N', '-o', fmt], capture_output=True, text=True, env=dict(os.environ, TZ='UTC'), check=True)
    PROTO = {'1': 'icmp', '6': 'tcp', '17': 'udp', '50': 'esp'}   # -N prints protocol numbers
    def iso(s): return s.strip().replace(' ', 'T') + 'Z'
    lines, n = [], 0
    def flush():
        global lines
        if lines:
            r = req('POST', '/_bulk', ('\n'.join(lines) + '\n').encode(), 'application/x-ndjson')
            if r.get('errors'): sys.exit('bulk errors: ' + json.dumps(r)[:500])
            lines = []
    for row in p.stdout.splitlines():
        f = [x.strip() for x in row.split('|')]
        if len(f) != 10: continue
        doc = {"@timestamp": iso(f[0]), "event.end": iso(f[1]), "network.transport": PROTO.get(f[2], f[2]),
               "source.ip": f[3], "destination.ip": f[4], "source.port": int(f[5]), "destination.port": int(f[6]),
               "tcp.flags": f[7], "network.packets": int(f[8]), "network.bytes": int(f[9]), "observer.name": observer}
        lines.append(json.dumps({"index": {"_index": index}})); lines.append(json.dumps(doc)); n += 1
        if len(lines) >= 10000: flush()
    flush(); req('POST', '/' + index + '/_refresh')
    print(n, 'records sent')
    ```

Here's what the script does, in order.

1. **It creates the mapping first.** Address fields are set to the `ip` type so that range conditions such as `10.10.0.0/16` work; bytes and packets are numbers (`long`) and times are `date`. Load without a mapping and Elasticsearch guesses the types; if the addresses end up as text, range searches won't work (the type problems from lesson 2.13).
2. **It runs nfdump with `TZ=UTC`** to get the times in UTC, and adds `Z` at the end to state clearly "this is UTC". As lesson 3.3 showed, nfdump output carries no time zone, so if you forget this, the data can go in nine hours out.
3. **It uses `-N` to get plain numbers** (`58170523` rather than `58.2 M`). But with `-N` the protocol also comes out as a number (6, 17) rather than a name, so the script converts it to `tcp` and `udp`. The first time I loaded it I didn't know this, and `network.transport` ended up holding `6` and `17`. A habit of skimming the values once after loading catches this sort of thing.
4. The field names follow Elastic's common schema (ECS): `source.ip`, `destination.port`, `network.bytes` and so on. They're the same names as the other logs in lesson 2.13, which makes them easy to view together.

```bash
python3 nf2es.py flows/core flows-core core
```

**(Actual output)**

```text
104048 records sent
```

## 4. Did it all arrive? { #verify-load }

**Goal:** check that the indexed document count, byte total and first and last times match the source (`nfdump -I`).

**Why it matters:** during loading, lines can quietly go missing (ones that don't fit the format), times can shift (time zones) and numbers can be truncated. Every chart from here on trusts this index, so this is where to line it up.

ES|QL is Elasticsearch's query language, written as a pipeline: `FROM index | command | command …` (lesson 2.13). In this lab, a small helper, `q.sh`, sends a query read from standard input with `curl`.

```bash
cat > q.sh <<'EOF'
#!/bin/sh
# Run an ES|QL query read from stdin, print a text table
python3 -c 'import json,sys; print(json.dumps({"query": sys.stdin.read()}))' | curl -s -H 'Content-Type: application/json' 'localhost:9200/_query?format=txt' --data-binary @-
EOF
chmod +x q.sh
```

- `python3 -c '…'`: wraps the query text safely as JSON (handling quotes and line breaks).
- `_query?format=txt`: returns the ES|QL result as a human-readable table.

```bash
./q.sh <<'EOF'
FROM flows-core
| STATS records = COUNT(*), bytes = SUM(network.bytes), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp)
EOF
```

- `STATS … = function(…)`: computes the count, sum, minimum and maximum over everything.
- Naming the columns `first` and `last` causes a syntax error. In ES|QL, `first`/`last` are reserved words used in sort options (`NULLS FIRST`), hence `first_seen` (an error I ran into myself).

**(Actual output)**

```text
    records    |     bytes     |       first_seen       |       last_seen
---------------+---------------+------------------------+------------------------
104048         |5880891573     |2026-11-08T15:00:00.000Z|2026-11-15T14:59:37.632Z
```

**Interpretation:** 104,048 documents and 5,880,891,573 bytes, **exactly the same** as `nfdump -I`. The first time, `2026-11-08T15:00:00Z`, is midnight on 9 November KST. The last time is the **start** time of the last flow, so it's slightly earlier than `Last` in `-I` (the end of the last flow). That's a difference in what was counted, not a problem.

## 5. Looking day by day: whose day is it? { #daily }

**Goal:** see how much moved each day, by direction (in, out and internal).

**Why it matters:** reducing a week to seven lines makes "a normal day" and "a different day" obvious at once. But depending on where you draw the boundary of a "day", an event can **move to a different day**.

First, group the internal traffic by day without setting a time zone.

```bash
./q.sh <<'EOF'
FROM flows-core
| WHERE CIDR_MATCH(source.ip, "10.10.0.0/16") AND CIDR_MATCH(destination.ip, "10.10.0.0/16")
| STATS MB = ROUND(SUM(network.bytes) / 1000000.0, 1) BY day = DATE_TRUNC(1 day, @timestamp)
| SORT day
EOF
```

- `CIDR_MATCH(address, "range")`: true if the address is in that range. It works because we loaded the addresses as the `ip` type in section 3.
- `DATE_TRUNC(1 day, @timestamp)`: rounds the time down to midnight that day; `BY day = …` groups by that value.
- `ROUND(SUM(…) / 1000000.0, 1)`: converts bytes to MB (millions of bytes), to one decimal place.

**(Actual output)**

```text
      MB       |          day
---------------+------------------------
161.4          |2026-11-08T00:00:00.000Z
312.7          |2026-11-09T00:00:00.000Z
317.8          |2026-11-10T00:00:00.000Z
1378.0         |2026-11-11T00:00:00.000Z
304.3          |2026-11-12T00:00:00.000Z
315.6          |2026-11-13T00:00:00.000Z
158.8          |2026-11-14T00:00:00.000Z
```

Wednesday 11 November seems to stick out, and there's a Sunday 8 November that shouldn't be in the data at all. Why? Because ES|QL computes date functions **in UTC by default**. A KST day starts at 15:00 UTC the day before, so 00:00–09:00 KST on the 9th fell into UTC's 8th, and an event in the early hours of Thursday KST was grouped under Wednesday UTC. Tell the people on site "something was odd on Wednesday" and they'll search the wrong day.

In ES|QL you can put `SET time_zone` in front of a query to change the time zone used by date functions (there's also a `time_zone` request parameter that does the same). Let's group again, this time with direction as well.

```bash
./q.sh <<'EOF'
SET time_zone = "Asia/Seoul";
FROM flows-core
| EVAL dir = CASE(CIDR_MATCH(source.ip, "10.10.0.0/16") AND NOT CIDR_MATCH(destination.ip, "10.10.0.0/16"), "out",
                  CIDR_MATCH(destination.ip, "10.10.0.0/16") AND NOT CIDR_MATCH(source.ip, "10.10.0.0/16"), "in",
                  "internal")
| STATS MB = ROUND(SUM(network.bytes) / 1000000.0, 1) BY day = DATE_TRUNC(1 day, @timestamp), dir
| EVAL day = DATE_FORMAT("yyyy-MM-dd EEE", day)
| SORT day, dir
EOF
```

- `SET time_zone = "Asia/Seoul";`: makes this query's date calculations (`DATE_TRUNC`, `DATE_FORMAT`, `DATE_EXTRACT`) use the Seoul time zone.
- `EVAL dir = CASE(condition, value, condition, value, otherwise)`: creates a new field, `dir`: `out` if the source is internal and the destination outside, `in` for the reverse, and `internal` for the rest.
- `DATE_FORMAT("yyyy-MM-dd EEE", day)`: turns the date into text with the day of the week.

**(Actual output)**

```text
      MB       |      dir      |      day
---------------+---------------+---------------
446.8          |in             |2026-11-09 Mon
306.1          |internal       |2026-11-09 Mon
14.0           |out            |2026-11-09 Mon
456.9          |in             |2026-11-10 Tue
320.1          |internal       |2026-11-10 Tue
15.1           |out            |2026-11-10 Tue
475.8          |in             |2026-11-11 Wed
319.5          |internal       |2026-11-11 Wed
16.2           |out            |2026-11-11 Wed
458.3          |in             |2026-11-12 Thu
1375.8         |internal       |2026-11-12 Thu
15.9           |out            |2026-11-12 Thu
452.1          |in             |2026-11-13 Fri
304.2          |internal       |2026-11-13 Fri
15.7           |out            |2026-11-13 Fri
30.5           |in             |2026-11-14 Sat
170.2          |internal       |2026-11-14 Sat
531.6          |out            |2026-11-14 Sat
2.0            |in             |2026-11-15 Sun
152.6          |internal       |2026-11-15 Sun
1.3            |out            |2026-11-15 Sun
```

**Interpretation:** the weekdays look alike: about 450 MB in (downloads during work), about 310 MB internal and about 15 MB out. At the weekend, with nobody in, inbound drops sharply. Two days depart from this: **Thursday's 1,375.8 MB internal** (more than four times normal) and **Saturday's 531.6 MB out** (more than 30 times a weekday, and at a weekend with almost nobody in). And once the time zone is set, the odd day moves from Wednesday to Thursday.

## 6. Hourly charts: what normal looks like { #hourly }

**Goal:** chart the same data by hour to see the rhythm within each day and the hours that stick out.

```bash
./q.sh <<'EOF'
SET time_zone = "Asia/Seoul";
FROM flows-core
| EVAL dir = CASE(CIDR_MATCH(source.ip, "10.10.0.0/16") AND NOT CIDR_MATCH(destination.ip, "10.10.0.0/16"), "out",
                  CIDR_MATCH(destination.ip, "10.10.0.0/16") AND NOT CIDR_MATCH(source.ip, "10.10.0.0/16"), "in",
                  "internal")
| STATS bytes = SUM(network.bytes) BY hour = DATE_TRUNC(1 hour, @timestamp), dir
| LIMIT 1000
EOF
```

- `DATE_TRUNC(1 hour, …)`: rounds down to the hour. A week is 168 slots per direction.
- `LIMIT 1000`: unless you say otherwise, ES|QL cuts results at 1,000 rows (the default), so set it yourself when there are many rows. This query returns at most 504 rows, so 1,000 is enough.

Figure 2 draws this result in three panels, one per direction.

**Figure 2. Hourly volume (MB), core switch flows, KST**

![Bar charts of hourly volume in three panels: in, out and internal. Weekday daytime inbound, the internal backup at 01:00 every night, internal transfers at 02:00–03:00 on Thursday and outbound at 03:00 on Saturday are visible](../../../assets/network-forensics/flows-hourly-volume.png){ loading=lazy }

**What to look for:** the three panels have **different vertical scales** (inbound goes up to 60 MB, the others to 600 MB). Don't compare amounts between panels; look at the shape within each one.

- **In** (top): bars rise from 09:00 to 18:00 on weekdays, with one lower slot around lunch. The small bar at about 03:00 is updates on PCs that were left on. The weekend is almost empty. This is the company's **normal rhythm**.
- **Internal** (bottom): a bar of around 150 MB appears at 01:00 every night. It's the same time on all seven nights, so it looks like a scheduled job (a backup). Low bars continue through weekday daytime from file server use. But **at 02:00 and 03:00 on Thursday** there are two bars more than three times the size of the backup. That shape isn't part of the normal rhythm.
- **Out** (middle): on weekdays the bars are so small they hug the baseline. Only one slot, **03:00 on Saturday**, shoots up past 500 MB.

**[Caution] Log scales.** When amounts differ by several orders of magnitude, the vertical axis is sometimes drawn on a log scale (1, 10, 100, 1000…). Small bars become visible, but **a tenfold difference looks like one step**, so a big event can look ordinary and small wobbles can look large. When you read a dashboard someone else built, check first whether the axis is logarithmic, and when you put a chart in a report, state the axis scale.

A chart only tells you where to look. Calling the 01:00 bars "the backup" is still a **hypothesis** too. In section 8 we'll confirm with a query who sent what to whom.

## 7. Finding always-on conversations { #always-on }

**Goal:** find outbound conversations that appear in **almost every hour**.

**Why it matters:** what people do has a rhythm (arriving, lunch, leaving, weekends). A program that contacts the outside at a fixed interval, a **beacon**, appears steadily day and night instead. Of course, legitimate programs such as update checks, time sync and DNS forwarding behave that way too, so "always on" is a lead, not evidence. Beacon detection in general is covered in the separate [Beaconing and C2 detection](../../../network/beaconing-c2.md) page.

```bash
./q.sh <<'EOF'
FROM flows-core
| WHERE CIDR_MATCH(source.ip, "10.10.0.0/16") AND NOT CIDR_MATCH(destination.ip, "10.10.0.0/16")
| EVAL hour = DATE_TRUNC(1 hour, @timestamp)
| STATS records = COUNT(*), hours = COUNT_DISTINCT(hour), avg_bytes = ROUND(AVG(network.bytes)) BY source.ip, destination.ip
| SORT hours DESC, records DESC | LIMIT 8
EOF
```

- `COUNT_DISTINCT(hour)`: counts how many **different hours** the conversation appeared in. A week is 168 hours.
- The time zone doesn't matter for this query, since it only counts how many hours the conversation spans.

**(Actual output)**

```text
    records    |     hours     |   avg_bytes   |   source.ip   |destination.ip
---------------+---------------+---------------+---------------+---------------
5175           |168            |64.0           |10.10.1.10     |192.0.2.53
168            |168            |76.0           |10.10.1.10     |192.0.2.123
8029           |134            |1012.0         |10.10.6.23     |203.0.113.99
48             |38             |4104.0         |10.10.6.19     |198.51.100.16
39             |33             |4256.0         |10.10.6.19     |203.0.113.25
45             |32             |4520.0         |10.10.6.13     |198.51.100.10
39             |32             |3980.0         |10.10.6.17     |198.51.100.11
38             |32             |4847.0         |10.10.6.19     |198.51.100.14
```

The two lines present in all 168 hours are the domain controller (`10.10.1.10`) forwarding queries to an external DNS server and talking to a time server (`.123`, time sync). That's natural for a server. From the fourth line on, user PCs use services during working hours, appearing in 32–38 hours (weekday daytime). In between, **user PC `10.10.6.23` talked to `203.0.113.99` 8,029 times across 134 hours**. That means a PC used by a person contacted the outside without missing a single hour, nights and weekend included. 134 is exactly the number of hours from 10:00 on Tuesday to the end of Sunday.

Charting how many times per hour makes the shape clearer.

**Figure 3. Records per hour (source → destination direction), KST**

![Bar charts of records per hour for three conversations. DNS forwarding is busier during working hours and quieter at night. The ordinary PC appears only on weekday daytimes. 10.10.6.23 to 203.0.113.99 is flat at about 60 an hour, day and night, from 10:00 on Tuesday](../../../assets/network-forensics/flows-hourly-records.png){ loading=lazy }

**What to look for:** the three panels share the same vertical scale. DNS forwarding at the top is always there, but it **follows the human rhythm**, busier by day and quieter at night, because people use the web during the day. The ordinary PC in the middle is only there on weekday daytimes. `10.10.6.23 → 203.0.113.99` at the bottom is **flat at about 60 an hour from 10:00 on Tuesday, regardless of day or night or day of the week**. It shares "always there" with DNS forwarding, but differs in having no human rhythm at all.

I measured the intervals too. nfdump extracted just the start times of that conversation and passed them to a short script that summarises the gaps between neighbouring records.

??? note "intervals.py (summarising the gaps between start times)"
    ```python
    # Read start times (one per line, nfdump fmt:%ts) and summarise the gaps between them
    import sys, statistics as st
    from datetime import datetime
    ts = [datetime.strptime(l.strip(), '%Y-%m-%d %H:%M:%S.%f') for l in sys.stdin if l.strip()]
    gaps = [(b - a).total_seconds() for a, b in zip(ts, ts[1:])]
    print(f'records {len(ts)}, gaps {len(gaps)}')
    print(f'min {min(gaps):.1f}s  median {st.median(gaps):.1f}s  max {max(gaps):.1f}s  mean {st.mean(gaps):.1f}s  stdev {st.pstdev(gaps):.1f}s')
    inside = sum(1 for g in gaps if 54 <= g <= 66)
    print(f'gaps between 54 and 66 s: {inside} ({inside / len(gaps):.1%})')
    ```

```bash
TZ=UTC nfdump -R flows/core -q -O tstart -o "fmt:%ts" 'src host 10.10.6.23 and dst host 203.0.113.99' | python3 intervals.py
TZ=UTC nfdump -R flows/core -q -O tstart -o "fmt:%ts" 'src host 10.10.1.10 and dst host 192.0.2.53' | python3 intervals.py
```

- `-o "fmt:%ts"`: prints only the start time, one per line. They must be sorted in time order with `-O tstart` for the gaps to be right.
- `stdev` (standard deviation): how widely the gaps scatter around the mean. The smaller it is, the more regular.

**(Actual output)**

```text
records 8029, gaps 8028
min 46.6s  median 60.0s  max 79.6s  mean 60.0s  stdev 3.5s
gaps between 54 and 66 s: 8026 (100.0%)

records 5175, gaps 5174
min 0.0s  median 38.3s  max 2504.7s  mean 116.7s  stdev 234.8s
gaps between 54 and 66 s: 309 (6.0%)
```

**Interpretation:** ① Observed facts: from 10:14 on Tuesday to the end of Sunday, `10.10.6.23` connected to `203.0.113.99:443` 8,029 times, with a mean gap of 60.0 seconds and a standard deviation of 3.5 seconds; almost every gap falls between 54 and 66 seconds. The amount exchanged each time is small, about 1 KB on average. For comparison, the DNS forwarding gaps scatter from 0 seconds to over 40 minutes (standard deviation 234.8 seconds). ② Hypothesis: this may be a beacon with jitter of about ±10% around 60 seconds. It could also be a legitimate program (a messaging app, a remote management tool, a security product's status reports). ③ Conclusion that needs more evidence: you need to know which process on that PC made the connections (endpoint records), what name `203.0.113.99` was looked up as (DNS logs; the PC may also have connected straight to the address without DNS), the address's owner and reputation (GeoIP from lesson 1.14, threat intelligence), and the TLS SNI or certificate (lesson 1.12). And **when it started** (10:14 on Tuesday) is the next lead: we need to see what happened on that PC just before then.

## 8. First-seen destinations, rare ports and overnight internal movement { #new-and-rare }

**Goal:** gather more leads with three questions. Which external destinations **first appeared** partway through the week? Which outbound **ports** are rare? What moved internally **overnight**?

**First-seen destinations.** Look at external destinations that first appeared after Monday afternoon (15:00 KST, 06:00 UTC). The usual services all appear at least once on Monday morning, so anything first seen after that is likely to be "something not normally there".

```bash
./q.sh <<'EOF'
FROM flows-core
| WHERE CIDR_MATCH(source.ip, "10.10.0.0/16") AND NOT CIDR_MATCH(destination.ip, "10.10.0.0/16")
| STATS first_seen = MIN(@timestamp), records = COUNT(*), MB = ROUND(SUM(network.bytes) / 1000000.0, 1) BY destination.ip
| WHERE first_seen > "2026-11-09T06:00:00Z"
| SORT first_seen
EOF
```

- `STATS first_seen = MIN(@timestamp) BY destination.ip`: finds the time each destination first appeared.
- The second `WHERE`: a condition on the grouped **results**. ES|QL applies commands top to bottom, so a `WHERE` before `STATS` filters records and a `WHERE` after `STATS` filters the aggregated results. The same `WHERE` means different things depending on where it sits.

**(Actual output)**

```text
       first_seen       |    records    |      MB       |destination.ip
------------------------+---------------+---------------+---------------
2026-11-10T01:14:22.000Z|8029           |8.1            |203.0.113.99
2026-11-13T18:02:17.000Z|10             |529.5          |198.51.100.150
```

Only two. One is `203.0.113.99` from section 7 (01:14 Tuesday UTC = 10:14 Tuesday KST). The other is **`198.51.100.150`, first seen at 03:02 on Saturday KST**, with 10 records and 529.5 MB. Its time and size match the 03:00 Saturday bar in Figure 2.

**Rare ports.** Group the outbound records by destination port.

```bash
./q.sh <<'EOF'
FROM flows-core
| WHERE CIDR_MATCH(source.ip, "10.10.0.0/16") AND NOT CIDR_MATCH(destination.ip, "10.10.0.0/16")
| STATS records = COUNT(*), sources = COUNT_DISTINCT(source.ip), MB = ROUND(SUM(network.bytes) / 1000000.0, 1) BY network.transport, destination.port
| SORT MB DESC
EOF
```

**(Actual output)**

```text
    records    |    sources    |      MB       |network.transport|destination.port
---------------+---------------+---------------+-----------------+----------------
10             |1              |529.5          |tcp              |22
24077          |22             |80.0           |tcp              |443
5175           |1              |0.3            |udp              |53
168            |1              |0.0            |udp              |123
```

The only outbound TCP this company normally uses is 443, yet **10 records to port 22 (SSH) left from a single source**, and they account for most of everything that went out all week. The `sources` column, "how many devices used it", is what matters here: 443 used by 22 devices and 22 used by one carry different weight. To see which source it was, add `BY source.ip` with the same conditions (it's `10.10.6.23`).

**Overnight internal movement.** Group internal traffic between 00:00 and 06:00 KST by source and destination.

```bash
./q.sh <<'EOF'
SET time_zone = "Asia/Seoul";
FROM flows-core
| WHERE CIDR_MATCH(source.ip, "10.10.0.0/16") AND CIDR_MATCH(destination.ip, "10.10.0.0/16")
  AND DATE_EXTRACT("hour_of_day", @timestamp) < 6
| STATS records = COUNT(*), MB = ROUND(SUM(network.bytes) / 1000000.0, 1),
        nights = COUNT_DISTINCT(DATE_TRUNC(1 day, @timestamp)) BY source.ip, destination.ip
| SORT MB DESC | LIMIT 6
EOF
```

- `DATE_EXTRACT("hour_of_day", @timestamp) < 6`: extracts just the hour and selects 00:00–05:59. Thanks to `SET time_zone`, that's in KST.
- `nights = COUNT_DISTINCT(DATE_TRUNC(1 day, …))`: counts how many nights it appeared on. This is the column that separates a job that runs every night from something that happened once.

**(Actual output)**

```text
    records    |      MB       |    nights     |   source.ip   |destination.ip
---------------+---------------+---------------+---------------+---------------
7              |1090.6         |7              |10.10.1.20     |10.10.2.30
24             |526.5          |1              |10.10.5.12     |10.10.6.23
16             |516.1          |1              |10.10.1.50     |10.10.5.12
7              |17.4           |7              |10.10.2.30     |10.10.1.20
16             |9.6            |1              |10.10.5.12     |10.10.1.50
24             |7.7            |1              |10.10.6.23     |10.10.5.12
```

The first and fourth lines are between the file server and the backup server on **all seven nights**, which fits the "backup" hypothesis from section 6 (final confirmation comes from the backup software's records). The other four lines appeared on **just one night**, and they tie three addresses together: 516.1 MB from the database server `10.10.1.50` to the admin PC `10.10.5.12`, 526.5 MB from the admin PC to the user PC `10.10.6.23`, and small reverse-direction records between both pairs. That user PC is **the same address** as the beacon candidate in section 7 and the source of Saturday's SSH.

## 9. More questions: flags, long conversations, both directions for one address { #more-questions }

**Goal:** up to section 8 we asked "when, where to and how much". Here we use other fields in the flows to ask three more things: **was the connection actually set up** (TCP flags), **how long did it last** (start and end times), and what do we see when we gather one address **in both directions**?

**Filtering on TCP flags.** As we saw in lesson 3.3, section 6.1, a record with only SYN and no reply is the trace of a failed connection attempt (a port sweep, a host that's switched off), and a record with RST in it is the trace of a refusal or a forced close. `nf2es.py` loaded nfdump's flag string (eight characters like `...AP.SF`) straight into `tcp.flags`, so we compare it as text.

```bash
./q.sh <<'EOF'
FROM flows-core
| WHERE network.transport == "tcp"
| EVAL syn_only = tcp.flags == "......S.", has_rst = tcp.flags LIKE "*R*"
| STATS records = COUNT(*), syn_only = COUNT(CASE(syn_only, 1, null)), with_rst = COUNT(CASE(has_rst, 1, null))
EOF
```

- `tcp.flags == "......S."`: records with **only** SYN set. This means the same as nfdump's `flags 0x02`. Writing `LIKE "*S*"` would catch every record that **contains** an S, so watch out (the same trap as lesson 3.3, section 6.1).
- `COUNT(CASE(condition, 1, null))`: counts only the rows where the condition holds, because `COUNT` skips nulls.

**(Actual output)**

```text
    records    |   syn_only    |   with_rst    
---------------+---------------+---------------
61266          |0              |0              
```

Among this week's 61,266 TCP records from the core switch there isn't **a single one** with only SYN or with RST. Running `flags 0x02` and `flags R` in nfdump also gave zero. That's because `mk34.py`, which built the practice data, was written so that every connection between segments is set up and closed cleanly. On a real company network this number would never be zero, thanks to connections to PCs that are switched off and connections a firewall cuts, so learn **the usual rate** first and then look for sources that stand out from it. In the same data, though, the user-segment sensor (`flows/user`) has a night when 253 SYN-only records are packed into 13 seconds. Lesson 3.5, section 9.1 finds them with exactly this condition. Looking only at the core switch, you'd have got zero.

**Long conversations.** The gap between the start and end times (`DATE_DIFF`) gives the length of one record.

```bash
./q.sh <<'EOF'
FROM flows-core
| WHERE network.transport == "tcp" AND destination.port < 10000
| EVAL secs = DATE_DIFF("seconds", @timestamp, event.end)
| STATS records = COUNT(*), longest = MAX(secs), busy_min = ROUND(SUM(secs) / 60.0, 1),
        first_seen = MIN(@timestamp), last_seen = MAX(event.end) BY source.ip, destination.ip, destination.port
| WHERE longest >= 290
| SORT busy_min DESC | LIMIT 5
EOF
```

- `DATE_DIFF("seconds", @timestamp, event.end)`: how many seconds one record lasted.
- `longest >= 290`: keep only pairs whose longest record is close to five minutes. Why five minutes, we'll see below.
- `busy_min = SUM(secs)`: the lengths of all that pair's records added up, that is, the time the conversation was actually running. The gap between first and last (`first_seen` to `last_seen`) includes several sessions spread over days, so it doesn't work as a measure of length.
- `destination.port < 10000`: look only at records going to the server-side port. The flows in this data are recorded **one direction at a time**, so the reverse direction of the same conversation (source port 3389, destination a high number) is a separate record.

**(Actual output)**

```text
    records    |    longest    |   busy_min    |       first_seen       |       last_seen        |   source.ip   |destination.ip |destination.port
---------------+---------------+---------------+------------------------+------------------------+---------------+---------------+----------------
19             |312            |91.3           |2026-11-11T17:03:41.000Z|2026-11-11T18:35:41.003Z|10.10.6.23     |10.10.5.12     |3389            
18             |312            |80.5           |2026-11-09T05:52:05.000Z|2026-11-13T05:23:05.003Z|10.10.5.12     |10.10.1.50     |3389            
15             |309            |66.7           |2026-11-09T01:29:05.000Z|2026-11-13T00:27:05.003Z|10.10.5.11     |10.10.1.40     |3389            
13             |311            |55.7           |2026-11-09T01:30:05.000Z|2026-11-13T08:08:05.003Z|10.10.5.11     |10.10.1.20     |3389            
11             |310            |49.8           |2026-11-09T06:39:05.000Z|2026-11-12T01:49:05.003Z|10.10.5.12     |10.10.1.20     |3389            
```

**What to look for:** `longest` **stops at around 310 seconds** in every row, even though the remote desktop sessions ran for tens of minutes. That's the **active timeout** from lesson 3.1. By default the `nfpcapd` we used ends the record after 300 seconds and starts a new one, even if the connection carries on (a few more seconds pass before the record is closed, hence about 310). So **you can't find long connections by asking how many minutes one record lasts**; you have to look at how many records a pair has and the sum of their lengths. The value differs from device to device (1 minute, 30 minutes and so on), so check the collector's settings first.

The top row is the lead. User PC `10.10.6.23` stayed connected to admin PC `10.10.5.12` on 3389 (RDP) from 17:03 UTC on the 11th, that is, **from 02:03 to 03:35 KST on Thursday, 92 minutes** in one go. The 19 records are one long session. The other rows are admin PCs logging into servers over RDP, split into several short sessions over a number of days, which is what routine admin work looks like. RDP from a user PC to an admin PC is unusual in its direction alone. Lesson 3.5 follows this session in detail.

**Gathering one address in both directions.** Every query in section 8 was based on `source.ip` (the sending side). But what a machine **received** is in the records where it's the `destination.ip`. Filter on only one field and you miss half the conversation. Let's find beacon candidate `10.10.6.23` in both fields and group by peer.

```bash
./q.sh <<'EOF'
FROM flows-core
| WHERE source.ip == "10.10.6.23" OR destination.ip == "10.10.6.23"
| EVAL out = source.ip == "10.10.6.23",
       peer = CASE(out, TO_STRING(destination.ip), TO_STRING(source.ip)),
       sent = CASE(out, network.bytes, 0::long), recv = CASE(out, 0::long, network.bytes)
| STATS records = COUNT(*), packets = SUM(network.packets),
        sent_MB = ROUND(SUM(sent) / 1000000.0, 1), recv_MB = ROUND(SUM(recv) / 1000000.0, 1) BY peer
| EVAL KB_per_record = ROUND((sent_MB + recv_MB) * 1000.0 / records, 1)
| SORT sent_MB + recv_MB DESC | LIMIT 5
EOF
```

- `WHERE source.ip == … OR destination.ip == …`: fetches the address whichever side it's on. This means the same as nfdump's `host 10.10.6.23`.
- `peer`, `sent`, `recv`: depending on direction, hold the other address and the bytes sent or received. `0::long` casts the number 0 to `long`, the same type as `network.bytes`. A plain `0` gives a type mismatch error (an error I ran into myself).
- `KB_per_record`: the average number of KB carried per record.

**(Actual output)**

```text
    records    |    packets    |    sent_MB    |    recv_MB    |     peer      | KB_per_record 
---------------+---------------+---------------+---------------+---------------+---------------
20             |532555         |529.5          |10.1           |198.51.100.150 |26980.0        
48             |531276         |7.7            |526.5          |10.10.5.12     |11129.2        
358            |32479          |3.3            |28.4           |10.10.1.20     |88.5           
16058          |83227          |8.1            |11.5           |203.0.113.99   |1.2            
72             |6292           |0.2            |6.0            |198.51.100.16  |86.1           
```

**What to look for:** this table holds **three numbers** together: records (how many connections), packets, and bytes (how much was carried). Look at only one of them and you'll miss things.

- `198.51.100.150`: only 20 records (10 connections, one record per direction), yet 529.5 MB **sent**, about 27 MB per record. Sorted by record count, it would have been buried near the bottom of the 30 peers.
- `10.10.5.12`: the reverse, 526.5 MB **received**. The same PC took in 0.5 GB inside the company and sent 0.5 GB out.
- `203.0.113.99`: by far the most records, 16,058, but 1.2 KB each. Sorted by bytes alone, it would have dropped to fourth place and looked ordinary. The beacon from section 7 stands out in "how often"; the exfiltration stands out in "how much".

So when you look at one address, look at **both directions**, and at **records, packets and bytes together**. The record counts being double those in section 8 (10) is also because both directions are included.

**Attaching owners to addresses (ASN and GeoIP).** Once you have a list of external addresses, the next question is "who owns this address and which country is it in?" There are two ways. One is to add it before loading: have `nf2es.py` read the GeoIP database (mmdb) from [lesson 1.14](../part-1/working-environment-tips.md) and load fields such as `destination.as.number`, `destination.as.organization.name` and `destination.geo.country_iso_code` alongside. The other is to attach an `ip_location` (or `geoip`) processor to an Elasticsearch ingest pipeline so the fields are added as documents arrive. Either way, record **the date of the database you looked up**, because owners and locations change. The external addresses in this practice data are in ranges reserved for documentation (`198.51.100.0/24`, `203.0.113.0/24`), so no database returns anything for them and there's no output here. On real data, simply grouping by owner often makes the odd one out obvious: every usual destination belongs to a handful of big cloud providers, and this one address belongs to a small hosting company.

## 10. Doing the same in Kibana { #kibana }

I couldn't run Kibana in this environment, but the same index and the same queries work there too. Based on the official documentation (checked 2026-12-09), here are just the points to watch. For basic use of the interface, see lesson 2.13.

- **Discover can query with ES|QL.** You can paste in this lesson's queries, but the documentation advises **not** using `SET time_zone` inside Kibana. Kibana automatically uses the **`dateFormat:tz` advanced setting** for ES|QL date calculations (default `Browser`, meaning the time zone of the viewer's computer), and displays times with that setting too. If the investigation team is spread across countries, "a day" can differ from one browser to the next, so set `dateFormat:tz` to the site's time zone or to UTC and record it in your report.
- **The time picker applies.** If the index has an `@timestamp` field, Kibana's time filter is applied as well. The default range (last 15 minutes) shows none of this data (lesson 2.13), so widen it to 9–16 November 2026.
- **Charts with Lens.** You can build a bar chart directly from ES|QL results (Lens visualizations using ES|QL) and split it by a `BY` field, as in Figure 2. Always check whether the panels share a vertical scale. With a shared scale, the shape of a small panel gets flattened against the baseline; with separate scales, you mustn't compare amounts between panels.
- **If you use SOF-ELK**, convert the nfcapd files with `nfdump2sof-elk.sh` and drop them in the `nfarch/` input directory to see them in the ready-made NetFlow dashboards (lesson 2.13). Field names and time zone handling follow that distribution's configuration, though, so start by checking the counts against the source, as in section 4.

## 11. Lab results: leads to hand on to lesson 3.5 { #leads }

| Lead | Basis (this lesson) | Still unknown |
| --- | --- | --- |
| `10.10.6.23` → `203.0.113.99:443` at 60-second intervals from 10:14 Tuesday | section 7 query, Figure 3, interval summary | which program it is, and what happened just before it started |
| about 0.5 GB each way along `10.10.1.50` → `10.10.5.12` → `10.10.6.23` at 02:00–03:00 Thursday | section 5 daily table, Figure 2, section 8 overnight query | who did it with which account, and what data moved; why the admin PC is involved |
| `10.10.6.23` → `198.51.100.150:22` at 03:02 Saturday, 529.5 MB | section 5, Figure 2, section 8 new destination and port queries | whether what was sent is the data moved on Thursday, and who the address belongs to |
| `10.10.1.20` → `10.10.2.30` about 150 MB at 01:00 every night | section 8 overnight query (seven nights) | confirm with the backup job's records |

**Interpretation:** ① Observed facts: one user PC (`10.10.6.23`) appears in all three leads. It contacted the outside regularly from Tuesday, received about 0.5 GB in the early hours of Thursday that came from the database server side via an admin PC, and sent about 0.5 GB over SSH to a never-before-seen external address in the early hours of Saturday. ② Hypothesis: it could join up into a single story in which a PC infected on Tuesday was remotely controlled, used the admin PC as a stepping stone to gather data from the database, and exfiltrated it in the early hours of the weekend. ③ Conclusion that needs more evidence: this story is only **circumstantial, based on times and amounts lining up**. You need to know **which connections happened, in what order**, between that PC and the admin PC and between the admin PC and the servers in the early hours of Thursday (lesson 3.5), what happened inside the user segment (invisible to the core switch; lessons 3.5 and 3.6), and the authentication and process records from the endpoints and servers.

## 12. 2026 supplement { #updates-2026 }

- **[Supplement] Time zone settings in ES|QL** (checked: 2026-12-09). ES|QL date functions default to UTC and can be changed with `SET time_zone = "…";` at the start of the query or with the `time_zone` request parameter (`SET` takes precedence over the request parameter). In 9.4.3, both methods returned results stamped `+09:00` (run directly). Inside Kibana, the documentation advises following `dateFormat:tz` rather than using `SET`. [ES|QL SET directive](https://www.elastic.co/docs/reference/query-languages/esql/directives/set), [Use ES|QL in Kibana](https://www.elastic.co/docs/explore-analyze/query-filter/languages/esql-kibana).
- **[Caution] `COUNT_DISTINCT` can be approximate** (checked: 2026-12-09). `COUNT_DISTINCT` uses an approximation algorithm called HyperLogLog++. The documentation says counts below the precision threshold (default 3,000, maximum 40,000) are expected to be close to accurate, but doesn't guarantee it. The hour counts in this lab (at most 168) are far below the threshold, but when you use values such as "number of distinct destinations" on large data as evidence, count them again another way (nfdump with `sort -u`, lesson 3.3). [ES|QL COUNT_DISTINCT](https://www.elastic.co/docs/reference/query-languages/esql/functions-operators/aggregation-functions/count_distinct).
- **[Supplement] For live collection, Elastic's NetFlow integration** (checked: 2026-12-09). Elastic Agent's NetFlow Records integration (package 2.25.1) receives NetFlow v1, v5, v6, v7, v8 and v9 and IPFIX directly over UDP (default port 2055) and stores them with ECS fields. When investigating **archived nfcapd files**, as in this lab, you still need to extract them with nfdump and load them. [NetFlow Records Integration](https://www.elastic.co/docs/reference/integrations/netflow).

## 13. Summary { #summary }

- Before skimming charts, check against the source that **everything arrived** (count, totals, first and last times).
- Addresses need the `ip` mapping for range conditions (`CIDR_MATCH`) to work, and conversion mistakes such as nfdump `-N` printing protocol numbers are caught by skimming the values after loading.
- ES|QL buckets dates in UTC by default. Unless you decide "whose day it is" with `SET time_zone` (in Kibana, `dateFormat:tz`), events move to a different day.
- Learn the normal shape first (the working-hours rhythm, the nightly backup), then look for the hours and conversations that depart from it.
- Find "always-on conversations" by the number of hours they span (`COUNT_DISTINCT`) and how widely their intervals scatter, remembering that legitimate server activity can look the same.
- A single record's length is capped by the active timeout (300 seconds here), so find long connections by a pair's record count and the sum of their lengths. Gather one address in both directions, and look at records, packets and bytes together.
- First-seen destinations, ports used by only one device and internal movement on a single night make good leads. A lead isn't a conclusion; it's the next question.

## Review questions { #review }

**Question 1. (Checking the load)** A colleague loaded the same data. The document count matches at 104,048, but the byte total is almost exactly one-thousandth of the source. What would you suspect?

??? success "Answer and explanation"
    Most likely nfdump was run without `-N`, so bytes came out as **abbreviated text** like `58.2 M`, and the loader lost or mangled the units when converting them to numbers (for example, turning `58.2 M` into 58.2 or 58,200). Pick a few documents, compare them with the source's `-N` output, and reload with `-N`. That's why a matching count alone isn't reassurance.

**Question 2. (Time zones)** A colleague who only saw the first query in section 5 (no time zone) says "internal transfers spiked on Wednesday; let's look at Wednesday's working-hours records". What's wrong, and how do you fix it?

??? success "Answer and explanation"
    ES|QL's `DATE_TRUNC` split the days in UTC, so the events at 02:00–03:00 KST on Thursday were grouped under Wednesday UTC (17:00–18:00). Searching Wednesday's working hours will find nothing. Regroup with `SET time_zone = "Asia/Seoul";` (or `dateFormat:tz` in Kibana), or label results with their time zone from the start. And when talking to people on site, speak in the site's time zone.

**Question 3. (Always-on conversations)** In section 7, the domain controller talked to an external DNS server (`192.0.2.53`) in all 168 hours. Should that be treated as a beacon too?

??? success "Answer and explanation"
    It shares "always there", but that alone isn't grounds for calling it a beacon. A domain controller forwarding internal PCs' DNS queries outward is its normal role; as Figure 3 shows, it **follows the human rhythm**, busier by day and quieter at night, and its intervals scatter widely (standard deviation 234.8 seconds). Do check in the configuration that the destination really is the company's designated DNS server, though. There are attacks such as DNS tunnels that go out through a server doing its normal job, so there's still the step of checking the query contents (DNS logs, lesson 2.7).

**Question 4. (Intervals)** The beacon candidate's intervals had a mean of 60 seconds and a standard deviation of 3.5 seconds. What happens to this method if the attack tool uses a large jitter of 50%? What leads remain?

??? success "Answer and explanation"
    The intervals scatter widely between 30 and 90 seconds and the standard deviation grows, so the "regular interval" lead weakens. What remains: ① it appears constantly regardless of day or night or day of the week (number of hours, the flat shape in Figure 3); ② each exchange is small and similar in size; ③ there's a clear time when it first appeared (a new destination); ④ only one device uses that address. Don't rely on a single indicator; look at several together.

**Question 5. (Rare ports)** In section 8, 529.5 MB went out on port 22. How would you answer the view that "it went out over SSH, so it's encrypted and we can't know what was sent; investigation over"?

??? success "Answer and explanation"
    Flows can't show the content, but there's plenty you can do. Pull together the time (from 03:02 on Saturday), the sizes and spacing of the 10 records (whether it looks like several files sent one after another), the ratio between the sending and receiving sides (the shape of behaviour from lesson 3.2), when the address was first seen, and the same PC's earlier activity (whether the amount is similar to the roughly 0.5 GB it received on Thursday). Then request that PC's shell and process records, traces of archive creation, firewall and proxy logs, and ownership information for the receiving address. "No content" isn't the end of the conclusion; it's **the point where you move on to other evidence**.

**Question 6. (Reading the chart)** The three panels in Figure 2 have different vertical scales. A colleague looked only at this chart and said "more goes out than comes in". What would you point out?

??? success "Answer and explanation"
    The panels have different scales (inbound up to 60 MB, outbound up to 600 MB), so you mustn't compare amounts between panels by bar height. Comparisons between panels are made **in numbers**, as in the daily table in section 5. Over the week, inbound is far larger in total (about 450 MB every weekday). Use the chart to see the shape within each panel (rhythm and spikes), and confirm comparisons of amounts in the table.

**Question 7. (Following up the leads)** To confirm the "early Thursday internal movement" lead from the table in section 11 in lesson 3.5, are the core switch's flows enough on their own?

??? success "Answer and explanation"
    They may not be. The core switch only sees traffic **between segments** (lesson 3.2, section 2.1). Traffic between user PCs, that is, within `10.10.6.0/24`, isn't in the core flows. So if the attacker moved between PCs within the user segment, that part is missing. You need to look at the user-segment sensor's flows (`flows/user` in this lab), endpoint logon and process records, and server authentication logs together. Lesson 3.5 checks exactly this gap.

## References { #references }

- Tools used in this environment: nfdump and nfpcapd 1.7.3, Elasticsearch 9.4.3 (official Docker image, single node), the Python 3 standard library and matplotlib 3.11 (charts). Outputs obtained on 2026-12-09.
- Elastic, [ES|QL documentation](https://www.elastic.co/docs/explore-analyze/query-filter/languages/esql), [DATE_TRUNC](https://www.elastic.co/docs/reference/query-languages/esql/functions-operators/date-time-functions/date_trunc), [SET directive and time_zone](https://www.elastic.co/docs/reference/query-languages/esql/directives/set), [COUNT_DISTINCT](https://www.elastic.co/docs/reference/query-languages/esql/functions-operators/aggregation-functions/count_distinct). Checked: 2026-12-09.
- Elastic, [Use ES|QL in Kibana](https://www.elastic.co/docs/explore-analyze/query-filter/languages/esql-kibana) (time filter, `dateFormat:tz`), [Lens visualizations using ES|QL queries](https://www.elastic.co/docs/explore-analyze/visualize/esorql), [Kibana advanced settings](https://www.elastic.co/docs/reference/kibana/advanced-settings). Checked: 2026-12-09.
- Elastic, [NetFlow Records Integration](https://www.elastic.co/docs/reference/integrations/netflow). Checked: 2026-12-09.
- This site's [Beaconing and C2 detection](../../../network/beaconing-c2.md).

!!! note "About this page"
    A personal study note, rewritten in my own words from several learning resources. The practice data, loader script and charts are my own, and the scenario and addresses are hypothetical.
