---
title: "4.12 — Lab: processing many pcap files in one go (a batch script and passive DNS)"
tags:
  - training
  - network-forensics
  - cli
  - lab
---

# 4.12 — Lab: processing many pcap files in one go { #batch-processing-lab }

!!! abstract "What this lesson covers"
    - Running the same commands over **hundreds or thousands of pcaps** from several sensors, without missing any and in exactly the same way each time
    - Building a **batch processing script** that only ever reads the originals and writes its results into a separate tree **that mirrors the source folders**
    - Handling the untidiness of a real evidence folder: **gzip-compressed files, pcapng, a file cut short, and a file name with a space in it**
    - **Parallel processing** (`xargs -P`), a structure that is **safe to re-run** (it skips work already done), an **error log** and a **hash manifest**
    - Producing **passive DNS** records and asking questions across many files: record counts versus actual lookups, IP address → names, the difference between searching a `/24`, the real allocation block and the whole organisation (ASN), and a cluster of NXDOMAINs
    - Converting the results to JSON Lines so they're easy to load into a search platform such as the Elastic Stack

!!! note "Lab environment and conventions"
    The captures were built with Python 3.13 and scapy 2.8.0, and processed with bash 5, GNU findutils (`find`, `xargs`), and tshark and capinfos 4.2.2, in this environment (Ubuntu 24.04, 4 CPUs). The **(Hands-on output)** results were captured in the early hours of 14 December 2026 (KST). The case is **(hypothetical)** and every name, address and organisation is made up. The lesson builds on the command-line tools from Lessons 4.8 and 4.9 and the loop and `xargs` tips from Lesson 1.14.

## 1. Why batch processing? { #why }

With a handful of files you can type each command yourself. But if a sensor starts a new file every hour, three sensors give you 144 files in two days and more than 2,000 in a month. In real cases **tens of thousands** is common. Doing that by hand means you'll:

- **Miss things.** It's easy to lose track of which files you've done and which you haven't.
- **Drift.** Change one option halfway through and the before and after results can't be combined.
- **Struggle to explain it.** Later on, "which command, run on which files, produced this number?" becomes hard to answer.

So it pays to have **one script walk the whole tree, run the same commands on every file and leave the results in a predictable place**. In this lesson we build that script ourselves and use its output to answer questions that span several days and several sensors.

## 2. The situation and the lab data { #situation }

**(Hypothetical case)** Under case **`case-2026-412`** we've been handed two days (3–4 December 2026, UTC) of captures from three sensors. This time the captures only hold DNS. The goal is to build passive DNS records that show "who asked for which name, when, and what answer they got".

- **`hq-core/eth2`**: head-office PCs (`10.10.6.x`) ↔ the head-office DNS server (`10.10.1.53`)
- **`hq-edge/eth1`**: the head-office DNS server ↔ an upstream DNS server outside (`192.0.2.53`). This only shows up when the head-office server has to ask outside for a name it hasn't cached.
- **`branch-gw/eth0`**: branch PCs (`10.20.3.x`) ↔ the branch DNS server (`10.20.3.1`)
- **`manual-exports/`**: one capture someone took by hand on the head-office PC `10.10.6.27` and copied in

??? note "What's in the lab data (spoilers, so open it after the lab)"
    - 48 one-hour files per sensor (`20261203T0000Z` … `20261204T2300Z`), with more lookups during office hours (08:00–18:00 KST).
    - The untidiness: the first day's 24 `hq-edge` files are **gzip-compressed** (`.pcap.gz`), `branch-gw` switches to **pcapng** from day two (a sensor upgrade), `hq-core`'s `20261204T1300Z.pcap` is **cut short** (a sensor reboot), and the hand-made capture has a **space** in its name.
    - Names: internal (`*.corp.example`, SRV, PTR), news, weather and business services, developer services (`git.codehub.example` returns **two A records**), and sites at the hosting company HostLantern (three names share **one IP**, `198.18.79.33`; there are other addresses in the same company's block, and its name servers sit **outside** its main block).
    - On 4 December 2026 between 10:00 and 10:40 (UTC), the branch PC `10.20.3.17` asks for 64 made-up-looking names: 63 come back NXDOMAIN and just one resolves, to `192.0.2.201`.
    - The lookups in the hand-made capture were also picked up by the `hq-core` sensor.

??? example "mk412.py (builds two days of captures from three sensors; needs scapy)"
    ```python
    #!/usr/bin/env python3
    """mk412.py (lesson 4.12, hypothetical case): two days of DNS traffic from three sensors, written the way
    real collectors leave it: one file per sensor per hour, in a directory per sensor and interface.
    Real-world untidiness is included on purpose: one sensor's older files are gzip-compressed, another
    switches to pcapng after an upgrade, one file is cut short by a reboot, and a hand-made export has a space
    in its name.   Usage: python3 mk412.py OUTDIR   (needs scapy)"""
    import sys, os, gzip, random, string
    from scapy.all import Ether, IP, UDP, DNS, DNSQR, DNSRR, PcapWriter
    from scapy.layers.dns import DNSRRSRV
    from scapy.utils import PcapNgWriter

    R = random.Random(412)
    OUT = sys.argv[1]
    D0 = 1796256000                                   # 2026-12-03 00:00:00 UTC
    HOURS = 48
    GW = '52:54:00:00:00:fe'
    def mac(ip): return '52:54:00:%02x:%02x:%02x' % tuple(int(x) for x in ip.split('.')[1:])

    # ---- the hypothetical name space ----
    A = {   # name: (list of answers as (type, value), ttl)
        'wiki.corp.example': ([('A', '10.10.1.80')], 3600),
        'mail.corp.example': ([('A', '10.10.1.40')], 3600),
        'www.newsportal.example': ([('CNAME', 'newsportal.edge.cdnhost.example'), ('A', '203.0.113.81'), ('A', '203.0.113.82')], 60),
        'login.saas-office.example': ([('A', '192.0.2.30')], 300),
        'git.codehub.example': ([('A', '198.51.100.140'), ('A', '198.51.100.141')], 60),
        'api.codehub.example': ([('A', '198.51.100.142')], 60),
        'updates.vendor.example': ([('A', '198.51.100.20')], 1800),
        'weather.example': ([('A', '203.0.113.120')], 600),
        'blog.cafe-latte.example': ([('A', '198.18.79.33')], 300),                       # three sites on one shared
        'news.harbour-times.example': ([('A', '198.18.79.33')], 300),                    # hosting address
        'shop.kiwi-crafts.example': ([('CNAME', 'lb-07.hostlantern.example'), ('A', '198.18.79.33')], 300),
        'docs.tiny-wiki.example': ([('A', '198.18.79.140')], 300),                      # same /24
        'files.paper-boat.example': ([('A', '198.18.102.7')], 300),                     # same provider, another /24
        'status.hostlantern.example': ([('A', '198.18.64.10')], 300),
        'ns1.hostlantern.example': ([('A', '203.0.113.53')], 86400),                    # provider's name servers sit
        'ns2.hostlantern.example': ([('A', '203.0.113.54')], 86400),                    # outside its main block
        'ipv6.newsportal.example': ([('AAAA', '2001:db8:80::81')], 60),
    }
    SRV = ('_ldap._tcp.corp.example', 'dc01.corp.example', 389)
    PTRS = {'80.1.10.10.in-addr.arpa': 'wiki.corp.example', '40.1.10.10.in-addr.arpa': 'mail.corp.example'}
    COMMON = ['wiki.corp.example', 'mail.corp.example', 'www.newsportal.example', 'login.saas-office.example',
              'weather.example', 'updates.vendor.example', 'ipv6.newsportal.example']
    DEVS = ['git.codehub.example', 'api.codehub.example']
    WEB = ['blog.cafe-latte.example', 'news.harbour-times.example', 'shop.kiwi-crafts.example', 'docs.tiny-wiki.example',
           'files.paper-boat.example', 'status.hostlantern.example']

    SENSORS = {   # (subdir, clients, resolver)
        'hq-core/eth2': ([f'10.10.6.{i}' for i in range(21, 41)], '10.10.1.53'),
        'branch-gw/eth0': ([f'10.20.3.{i}' for i in range(11, 26)], '10.20.3.1'),
    }
    UPSTREAM = '192.0.2.53'
    files = {}          # relative path -> list of (t, pkt)
    def add(path, t, p): files.setdefault(path, []).append((t, p))

    def rrs(name, answers, ttl):
        out, owner = [], name
        for typ, val in answers:
            if typ == 'CNAME': out.append(DNSRR(rrname=owner, type='CNAME', ttl=ttl, rdata=val)); owner = val
            elif typ == 'A': out.append(DNSRR(rrname=owner, type='A', ttl=ttl, rdata=val))
            elif typ == 'AAAA': out.append(DNSRR(rrname=owner, type='AAAA', ttl=ttl, rdata=val))
        return out
    def exchange(path, t, cli, srv, name, qtype='A', nx=False):
        qid, sp = R.randint(1, 65535), R.randint(49152, 65535)
        q = DNS(id=qid, rd=1, qd=DNSQR(qname=name, qtype=qtype))
        e = lambda s, d: Ether(src=mac(s) if s.startswith('10.') else GW, dst=mac(d) if d.startswith('10.') else GW)
        add(path, t, e(cli, srv) / IP(src=cli, dst=srv) / UDP(sport=sp, dport=53) / q)
        if nx:
            r = DNS(id=qid, qr=1, rd=1, ra=1, rcode=3, qd=DNSQR(qname=name, qtype=qtype))
        elif qtype == 'SRV':
            r = DNS(id=qid, qr=1, rd=1, ra=1, qd=DNSQR(qname=name, qtype='SRV'),
                    an=DNSRRSRV(rrname=name, ttl=600, priority=0, weight=100, port=SRV[2], target=SRV[1]))
        elif qtype == 'PTR':
            r = DNS(id=qid, qr=1, rd=1, ra=1, qd=DNSQR(qname=name, qtype='PTR'), an=DNSRR(rrname=name, type='PTR', ttl=3600, rdata=PTRS[name]))
        else:
            ans, ttl = A[name]
            r = DNS(id=qid, qr=1, rd=1, ra=1, qd=DNSQR(qname=name, qtype=qtype), an=rrs(name, ans, ttl))
        add(path, t + R.uniform(0.0008, 0.02), e(srv, cli) / IP(src=srv, dst=cli) / UDP(sport=53, dport=sp) / r)

    def hourname(h): return '%s.pcap' % __import__('time').strftime('%Y%m%dT%H00Z', __import__('time').gmtime(D0 + h * 3600))

    for h in range(HOURS):
        base = D0 + h * 3600
        kst = (h % 24 + 9) % 24
        busy = 1.0 if 8 <= kst < 18 else 0.25                    # office hours (KST) are busier
        for sub, (clients, res) in SENSORS.items():
            path = f'{sub}/{hourname(h)}'
            n = int(R.randint(80, 120) * busy)
            for _ in range(n):
                t = base + R.uniform(0, 3599)
                c = R.choice(clients)
                k = R.random()
                if k < 0.06: nm, qt = SRV[0], 'SRV'
                elif k < 0.10: nm, qt = R.choice(list(PTRS)), 'PTR'
                elif k < 0.20: nm, qt = R.choice(DEVS), 'A'
                elif k < 0.32: nm, qt = R.choice(WEB), 'A'
                else:
                    nm = R.choice(COMMON); qt = 'AAAA' if nm.startswith('ipv6.') else 'A'
                if res == '10.10.1.53' and qt in ('A', 'AAAA') and not nm.endswith('corp.example') and R.random() < 0.4:
                    # a cache miss: the HQ resolver asks upstream first (seen by the edge sensor), then answers the client
                    exchange(f'hq-edge/eth1/{hourname(h)}', t, '10.10.1.53', UPSTREAM, nm, qt)
                    if nm in WEB and R.random() < 0.25:      # the resolver also looks up the provider's name server
                        exchange(f'hq-edge/eth1/{hourname(h)}', t + 0.01, '10.10.1.53', UPSTREAM, R.choice(['ns1.hostlantern.example', 'ns2.hostlantern.example']))
                    t += 0.03
                exchange(path, t, c, res, nm, qt)
    # day 2, 10:00-10:40 UTC: one branch PC asks for many made-up names (almost all NXDOMAIN), then one resolves
    h = 24 + 10; base = D0 + h * 3600
    for i in range(64):
        nm = ''.join(R.choice(string.ascii_lowercase) for _ in range(R.randint(11, 15))) + '.example'
        t = base + 60 + i * 37 + R.uniform(0, 5)
        if i == 51:
            A[nm] = ([('A', '192.0.2.201')], 60); exchange(f'branch-gw/eth0/{hourname(h)}', t, '10.20.3.17', '10.20.3.1', nm); found = nm
        else:
            exchange(f'branch-gw/eth0/{hourname(h)}', t, '10.20.3.17', '10.20.3.1', nm, nx=True)
    # a short capture someone took on a laptop and copied in by hand (space in the name)
    for i in range(12):
        exchange('manual-exports/laptop capture 10.10.6.27.pcap', D0 + 24 * 3600 + 5 * 3600 + i * 20, '10.10.6.27', '10.10.1.53', R.choice(DEVS))

    # the core sensor saw the laptop's lookups too (same packets, same times)
    files['hq-core/eth2/20261204T0500Z.pcap'] += files['manual-exports/laptop capture 10.10.6.27.pcap']

    # ---- write: edge day 1 gzip-compressed, branch day 2 pcapng, one core file cut short ----
    for path, lst in sorted(files.items()):
        lst.sort(key=lambda x: x[0])
        full = os.path.join(OUT, path)
        if path.startswith('branch-gw/') and path.split('/')[-1] >= '20261204': full = full[:-5] + '.pcapng'
        os.makedirs(os.path.dirname(full), exist_ok=True)
        w = (PcapNgWriter if full.endswith('.pcapng') else PcapWriter)(full, **({} if full.endswith('.pcapng') else {'linktype': 1}))
        for t, p in lst:
            p.time = t; w.write(p)
        w.close()
        if path == 'hq-core/eth2/20261204T1300Z.pcap':
            sz = os.path.getsize(full); os.truncate(full, sz // 2 + 7)       # the sensor rebooted mid-write
        if path.startswith('hq-edge/') and path.split('/')[-1] < '20261204':
            with open(full, 'rb') as f, gzip.GzipFile(full + '.gz', 'wb', mtime=0) as g: g.write(f.read())
            os.remove(full)
    for root, _, fs in os.walk(OUT):
        for f in fs: os.utime(os.path.join(root, f), (D0 + 2 * 86400, D0 + 2 * 86400))   # fixed mtimes
    print(len(files), 'capture files;', sum(len(v) for v in files.values()), 'packets; the name that resolved:', found)
    ```

## 3. Look over the folder you've been given { #survey }

Before processing anything, check **what's there, how many and in what format**. I removed write permission from the source folder first so it can't be changed by accident (`chmod -R a-w source_evidence`).

**(Hands-on output)**

```text
$ find source_evidence/pcaps -type f | sed -E 's|/[^/]+$||' | sort | uniq -c
     48 source_evidence/pcaps/branch-gw/eth0
     48 source_evidence/pcaps/hq-core/eth2
     48 source_evidence/pcaps/hq-edge/eth1
      1 source_evidence/pcaps/manual-exports
$ find source_evidence/pcaps -type f | sed -E 's/.*(\.pcap(ng)?(\.gz)?)$/\1/' | sort | uniq -c
     97 .pcap
     24 .pcap.gz
     24 .pcapng
$ du -sh source_evidence/pcaps
1.8M	source_evidence/pcaps
$ file source_evidence/pcaps/hq-edge/eth1/20261203T0000Z.pcap.gz source_evidence/pcaps/branch-gw/eth0/20261204T0000Z.pcapng | sed 's/,.*//'
source_evidence/pcaps/hq-edge/eth1/20261203T0000Z.pcap.gz:  gzip compressed data
source_evidence/pcaps/branch-gw/eth0/20261204T0000Z.pcapng: pcapng capture file - version 1.0
```

- 48 files per sensor plus one hand-made capture: 145 in total.
- There are **three** extensions (`.pcap`, `.pcap.gz`, `.pcapng`), and the script has to find all of them. Happily, tshark and capinfos read gzip-compressed captures and pcapng **as they are**, so there's no need to make uncompressed copies.

### 3.1 File names with spaces { #quoting }

`for f in $(find …)` is a common pattern, but the shell **splits the result on spaces**.

**(Hands-on output)**

```text
$ for f in $(find source_evidence/pcaps/manual-exports -type f); do echo "[$f]"; done
[source_evidence/pcaps/manual-exports/laptop]
[capture]
[10.10.6.27.pcap]

$ find source_evidence/pcaps/manual-exports -type f -print0 | while IFS= read -r -d "" f; do echo "[$f]"; done
[source_evidence/pcaps/manual-exports/laptop capture 10.10.6.27.pcap]
```

One file has become three pieces. Process it like that and the file turns into "a file that doesn't exist" and quietly drops out. Pass names separated by null characters with **`find -print0` and `xargs -0`** (or `read -d ""`), and always **quote variables like `"$f"`**. The script below does exactly that.

## 4. Designing the batch script { #design }

These are the principles the script follows.

| Principle | Why, and how |
| --- | --- |
| **Read the originals only** | Keep the source and output folders separate (`SRC_ROOT`, `OUT_ROOT`). Remove write permission from the source, and confirm with hashes at the end that nothing changed. |
| **Mirror the folder structure** | Write each result into the same subfolder as its source, with the same name and a different extension. One line of output tells you straight away which original it came from. |
| **Split the work into tasks** | Choose what to do per file with `TASKS` (`inventory`, `pdns`, `http` …). A new task is just one more `case` block. |
| **Safe to re-run** | If a result file exists and is newer than its source, skip it. If a run stops halfway, running it again only does what's left. Results are written to `.tmp` and renamed when finished, so a half-written file never looks "done". |
| **Collect the errors** | Warnings from the tools go into `errors.log` along with the file name. What was processed goes into `run.log`. |
| **Run in parallel** | `xargs -P` processes several files at once. Every file has its own output files, so the jobs don't trip over each other. |

??? example "pcapbatch.sh (the batch processing script)"
    ```bash
    #!/usr/bin/env bash
    # pcapbatch.sh — run the same set of tasks on every capture file under SRC_ROOT, and write the results into a
    # directory tree under OUT_ROOT that mirrors the source tree. Source files are only ever read.
    #   SRC_ROOT=... OUT_ROOT=... [TASKS="inventory pdns"] [JOBS=4] ./pcapbatch.sh
    # Inside each task these variables are available:
    #   src_file   full path of the capture being processed
    #   directory  its directory relative to SRC_ROOT (recreated under OUT_ROOT)
    #   filename   the file name without directories;  stem  the name without .gz/.pcap/.pcapng
    #   out        "$OUT_ROOT/$directory"
    set -u -o pipefail
    : "${SRC_ROOT:?set SRC_ROOT}" "${OUT_ROOT:?set OUT_ROOT}"
    TASKS=${TASKS:-"inventory pdns"}; JOBS=${JOBS:-1}
    HERE=$(cd "$(dirname "$0")" && pwd)
    mkdir -p "$OUT_ROOT"
    export SRC_ROOT OUT_ROOT TASKS HERE

    process_one() {
      local src_file=$1 rel directory filename stem out task dest
      rel=${src_file#"$SRC_ROOT"/}; directory=$(dirname "$rel"); filename=$(basename "$rel")
      stem=${filename%.gz}; stem=${stem%.pcapng}; stem=${stem%.pcap}
      out="$OUT_ROOT/$directory"; mkdir -p "$out"
      for task in $TASKS; do
        dest="$out/$stem.$task"
        if [ -s "$dest" ] && [ "$dest" -nt "$src_file" ]; then echo "SKIP $task $rel"; continue; fi
        case $task in
          ###### INVENTORY: one CSV row per capture (format, packets, first/last packet, sha256)
          inventory)
            capinfos -T -m -r -t -c -a -e -S "$src_file" 2>"$dest.err" \
              | awk -v f="$rel" -v h="$(sha256sum < "$src_file" | cut -c1-64)" -F, -v OFS=, '{$1 = "\"" f "\""; print $0, h}' > "$dest.tmp" ;;
          ###### PASSIVE DNS: one line per answer record (see pdns412.py)
          pdns)
            tshark -r "$src_file" -Y 'dns.flags.response == 1' -T fields -E separator=/t -E occurrence=a -E aggregator=, \
              -e frame.time_epoch -e ip.dst -e ip.src -e dns.flags.rcode -e dns.qry.name -e dns.qry.type \
              -e dns.resp.name -e dns.resp.type -e dns.resp.ttl -e dns.a -e dns.aaaa -e dns.cname -e dns.ptr.domain_name \
              -e dns.srv.target 2>"$dest.err" | python3 "$HERE/pdns412.py" > "$dest.tmp" ;;
          ###### HTTP HOSTS (example of another task; this data set has no HTTP, so the files stay empty)
          http)
            tshark -r "$src_file" -Y http.request -T fields -e frame.time_epoch -e ip.src -e http.host -e http.request.uri \
              2>"$dest.err" > "$dest.tmp" ;;
          *) echo "unknown task $task" >&2; return 1 ;;
        esac
        local rc=$?
        mv "$dest.tmp" "$dest"
        sed -i '/Running as user "root"/d' "$dest.err"          # noise that only appears when run as root
        if [ -s "$dest.err" ]; then sed "s|^|$rel: |" "$dest.err" >> "$OUT_ROOT/errors.log"; fi
        rm -f "$dest.err"
        echo "DONE $task $rel rc=$rc"
      done
    }
    export -f process_one

    find "$SRC_ROOT" -type f \( -name '*.pcap' -o -name '*.pcapng' -o -name '*.pcap.gz' \) -print0 | sort -z \
      | xargs -0 -n 1 -P "$JOBS" bash -c 'process_one "$1"' _ >> "$OUT_ROOT/run.log"
    echo "finished: $(command grep -c '^DONE' "$OUT_ROOT/run.log") done, $(command grep -c '^SKIP' "$OUT_ROOT/run.log") skipped (cumulative in run.log)"
    ```

??? example "pdns412.py (turns tshark output into passive DNS lines)"
    ```python
    #!/usr/bin/env python3
    """pdns412.py: turn tshark DNS response fields (tab-separated, from stdin) into passive-DNS lines, one line per
    answer record:  epoch|client|server|rcode|query|qtype|rrname|rrtype|answer|ttl
    A response with no answers (for example NXDOMAIN) still gives one line, with '-' for the answer fields.
    tshark -r FILE -Y "dns.flags.response == 1" -T fields -E separator=/t -E occurrence=a -E aggregator=, \
      -e frame.time_epoch -e ip.dst -e ip.src -e dns.flags.rcode -e dns.qry.name -e dns.qry.type \
      -e dns.resp.name -e dns.resp.type -e dns.resp.ttl -e dns.a -e dns.aaaa -e dns.cname -e dns.ptr.domain_name -e dns.srv.target"""
    import sys
    TYPES = {1: 'A', 2: 'NS', 5: 'CNAME', 12: 'PTR', 15: 'MX', 16: 'TXT', 28: 'AAAA', 33: 'SRV', 65: 'HTTPS'}
    RCODES = {0: 'NOERROR', 2: 'SERVFAIL', 3: 'NXDOMAIN', 5: 'REFUSED'}
    VALUE_FIELD = {'A': 9, 'AAAA': 10, 'CNAME': 11, 'PTR': 12, 'SRV': 13}
    split = lambda s: s.split(',') if s else []
    for line in sys.stdin:
        f = line.rstrip('\n').split('\t') + [''] * 14
        ts, cli, srv, rc, qn, qt = f[0], f[1], f[2], RCODES.get(int(f[3] or 0), f[3]), f[4], TYPES.get(int(f[5] or 0), f[5])
        names, types, ttls = split(f[6]), [TYPES.get(int(x), x) for x in split(f[7])], split(f[8])
        pools = {k: split(f[i]) for k, i in VALUE_FIELD.items()}
        if not types:
            print('|'.join([ts, cli, srv, rc, qn, qt, '-', '-', '-', '-'])); continue
        for n, t, ttl in zip(names, types, ttls):
            v = pools[t].pop(0) if pools.get(t) else '?'
            print('|'.join([ts, cli, srv, rc, qn, qt, n, t, v, ttl]))
    ```

These are the variables available inside the script. For example, if the original is `source_evidence/pcaps/hq-edge/eth1/20261203T0000Z.pcap.gz`:

| Variable | Value |
| --- | --- |
| `src_file` | `…/source_evidence/pcaps/hq-edge/eth1/20261203T0000Z.pcap.gz` |
| `directory` | `hq-edge/eth1` |
| `filename` | `20261203T0000Z.pcap.gz` |
| `stem` | `20261203T0000Z` |
| `out` | `…/derived_evidence/hq-edge/eth1` |

A passive DNS line has the format `time|client|server|rcode|query name|query type|record name|record type|answer|TTL`. There's **one line per answer record** in a response, and responses with no answers (NXDOMAIN and so on) still get one line. It's the tshark-based approach from Lesson 4.4, tidied up for batch processing.

!!! info "[Supplement] How this differs from dedicated passive DNS tools"
    Dedicated tools such as `passivedns` often **aggregate** records within a time window (repeating the same query and answer just bumps a counter) and add the trailing root dot to names (`example.com.`). The format in this lesson keeps **every response as it is** and doesn't add the trailing dot. Whatever tool produced the records, check **how it records them** (whether it aggregates, whether it adds the dot, whether it keeps responses with no answers) before you search.

## 5. Running it: one at a time, then in parallel { #run }

First I ran it one file at a time (`JOBS=1`).

**(Hands-on output)**

```text
$ time JOBS=1 ./pcapbatch.sh
finished: 290 done, 0 skipped (cumulative in run.log)
real	0m29.407s
user	0m22.991s
sys	0m8.874s
$ tail -3 derived_evidence/run.log
DONE pdns hq-edge/eth1/20261204T2300Z.pcap rc=0
DONE inventory manual-exports/laptop capture 10.10.6.27.pcap rc=0
DONE pdns manual-exports/laptop capture 10.10.6.27.pcap rc=0
```

That's 145 files with two tasks each, 290 tasks in about 29 seconds. I deleted the output folder and ran it again four at a time (`JOBS=4`), then ran the same command once more.

**(Hands-on output)**

```text
$ time JOBS=4 ./pcapbatch.sh
finished: 290 done, 0 skipped (cumulative in run.log)
real	0m8.909s
user	0m24.053s
sys	0m8.603s

$ JOBS=4 ./pcapbatch.sh        # run it again: nothing left to do
finished: 290 done, 290 skipped (cumulative in run.log)
$ command grep -c ^SKIP derived_evidence/run.log
290
```

- On 4 CPUs it dropped to **about 9 seconds**. These files are small, so most of the time goes on starting the tools and parallelism helps a lot. With large files **disk read speed** becomes the limit first, so rather than simply matching the CPU count, try a few settings and pick one.
- Running it again **skipped** all 290 tasks. So if processing stops halfway or new files arrive, you just run the same command again. On the other hand, **if you change what a task does** (adding an option, say), delete that task's results and run it again, or the old results stay put.

### 5.1 Checking the error log { #errors }

**(Hands-on output)** `errors.log`

```text
hq-core/eth2/20261204T1300Z.pcap: capinfos: An error occurred after reading 24 packets from "source_evidence/pcaps/hq-core/eth2/20261204T1300Z.pcap".
hq-core/eth2/20261204T1300Z.pcap: capinfos: The file "source_evidence/pcaps/hq-core/eth2/20261204T1300Z.pcap" appears to have been cut short in the middle of a packet.
hq-core/eth2/20261204T1300Z.pcap:   (will continue anyway, checksums might be incorrect)
hq-core/eth2/20261204T1300Z.pcap: tshark: The file "source_evidence/pcaps/hq-core/eth2/20261204T1300Z.pcap" appears to have been cut short in the middle of a packet.
```

This is a warning that `hq-core/eth2/20261204T1300Z.pcap` was **cut off in the middle of its last packet**. Both tools read as far as they could and carried on. That's not something to delete; it's something to **record**. Note in the report that "the core sensor's file for this hour is cut short after 13:32 (UTC)", and back up conclusions about that window with the other sensors.

!!! warning "Always open the error log"
    The biggest risk in batch processing is **silent failure**. A few unreadable files among thousands still leave the overall results looking plausible. That's why the script collects the tools' warnings instead of throwing them away. Running as root, as in this environment, makes tshark print a "Running as user root…" notice every time, so the script filters that out to stop it drowning the real problems.

## 6. Using the inventory to confirm the evidence scope { #inventory }

The `inventory` task writes one line per file with its format, packet count, first and last packet times, and SHA-256. Gather those into one CSV and you have an **evidence list**.

**(Hands-on output)**

```text
$ head -3 ../inventory.csv
file,format,packets,first_epoch,last_epoch,sha256
"branch-gw/eth0/20261203T0000Z.pcap",pcap,178,1796256057.489202,1796259565.607011,002e986ce3b26d9807806cf4f7f3b62e5f0a2f7ee74896c869354c8cf357e7a2
"branch-gw/eth0/20261203T0100Z.pcap",pcap,240,1796259648.265970,1796263152.781507,cf0ed5bd5b2f8bcb14cd80bb23e637cdc96b0c0913430ec6ab2c0f63f08040ef
$ python3 summarise inventory.csv
files: 145   packets: 12258   first: 2026-12-03 00:00:55   last: 2026-12-04 23:59:46 (UTC)
  branch-gw/eth0   pcap              24 files
  branch-gw/eth0   pcapng            24 files
  hq-core/eth2     pcap              48 files
  hq-edge/eth1     pcap              24 files
  hq-edge/eth1     pcap    gzip      24 files
  manual-exports   pcap               1 files
  branch-gw/eth0   48 of 48 hourly files present
  hq-core/eth2     48 of 48 hourly files present
  hq-edge/eth1     48 of 48 hourly files present
```

- 145 files and 12,258 packets in total, from 00:00 on 3 December to 23:59 on 4 December 2026 (UTC).
- Every sensor has **all 48 hourly files**. A missing hour means "no record", not "no activity". Checking this first stops you concluding later that "nothing happened at that time" when there simply wasn't a file.
- The hash is of **the file exactly as it sits on disk**. For `.pcap.gz` it's the hash of the compressed file. It must be on the same basis as the hashes in the source manifest for the two to be comparable.

## 7. Asking questions with passive DNS { #pdns }

### 7.1 How much did we produce? { #counts }

**(Hands-on output)**

```text
$ find . -name '*.pdns' | wc -l
145
$ for d in hq-core/eth2 hq-edge/eth1 branch-gw/eth0 manual-exports; do printf '%7d  %s\n' $(cat "$d"/*.pdns | wc -l) $d; done
   3208  hq-core/eth2
   1078  hq-edge/eth1
   3202  branch-gw/eth0
     17  manual-exports
$ cat $(find . -name '*.pdns') | wc -l
cat: ./manual-exports/laptop: No such file or directory
cat: capture: No such file or directory
cat: 10.10.6.27.pdns: No such file or directory
7488
$ find . -name '*.pdns' -print0 | xargs -0 cat | cut -d'|' -f4 | sort | uniq -c
   7442 NOERROR
     63 NXDOMAIN
```

Look at the third command. `cat $(find …)` split the file name with spaces and gave **7,488 lines, missing the 17 lines from the hand-made capture** (the per-folder totals above add up to 3,208 + 1,078 + 3,202 + 17 = 7,505). There was an error message, but if the output had been piped into another command you might never have noticed. Passing the names with `-print0 | xargs -0`, as in the fourth command, gives 7,442 + 63 = **7,505 lines**, which matches.

### 7.2 "How many lookups" isn't "how many lines" { #records-vs-queries }

I counted how many times `git.codehub.example` was looked up.

**(Hands-on output)**

```text
$ command grep -r '|git.codehub.example|' --include='*.pdns' . | head -4
./manual-exports/laptop capture 10.10.6.27.pdns:1796360400.008171000|10.10.6.27|10.10.1.53|NOERROR|git.codehub.example|A|git.codehub.example|A|198.51.100.140|60
./manual-exports/laptop capture 10.10.6.27.pdns:1796360400.008171000|10.10.6.27|10.10.1.53|NOERROR|git.codehub.example|A|git.codehub.example|A|198.51.100.141|60
./manual-exports/laptop capture 10.10.6.27.pdns:1796360460.007786000|10.10.6.27|10.10.1.53|NOERROR|git.codehub.example|A|git.codehub.example|A|198.51.100.140|60
./manual-exports/laptop capture 10.10.6.27.pdns:1796360460.007786000|10.10.6.27|10.10.1.53|NOERROR|git.codehub.example|A|git.codehub.example|A|198.51.100.141|60
$ command grep -rh '|git.codehub.example|' --include='*.pdns' . | wc -l
568
$ command grep -rh '|git.codehub.example|' --include='*.pdns' . | cut -d'|' -f1,2 | sort -u | wc -l
279
$ command grep -rh '|git.codehub.example|' --include='*.pdns' . | cut -d'|' -f1,2 | sort -u | cut -d'|' -f2 | awk '{print ($1=="10.10.1.53" ? "resolver (upstream lookups)" : "clients")}' | sort | uniq -c
    231 clients
     48 resolver (upstream lookups)
$ command grep -rc '|git.codehub.example|' --include='*.pdns' . | awk -F: '{split($1,p,"/"); s[p[2]"/"p[3]]+=$2} END{for(k in s) print s[k], k}' | sort -k2
220 branch-gw/eth0
242 hq-core/eth2
96 hq-edge/eth1
10 manual-exports/laptop capture 10.10.6.27.pdns
```

- There are **568** lines, but grouping by time and client gives **279 lookups**. Every answer for this name holds **two** A records, so each response became two lines.
- Of the 279, **48 are the head-office DNS server (`10.10.1.53`) asking outside** (`hq-edge`). These are **the next step of the same lookup**, made when a PC's query wasn't in the cache, so they shouldn't be added to the lookups the PCs made themselves (231).
- The hand-made capture's lines (10) are also in `hq-core` **with identical times**, so grouping by time and client folded them together naturally. Whenever you combine sources, keep in mind that **the same event may be recorded twice** (the same problem as the two sensors in Lesson 4.11).

### 7.3 One IP address, several names { #ip-to-names }

I looked at which names returned the address `198.18.79.33`, reading the fifth column (query name) and the seventh (record name) together.

**(Hands-on output)**

```text
$ command grep -rh '|198.18.79.33|' --include='*.pdns' . | cut -d'|' -f5,7 | sort | uniq -c
    135 blog.cafe-latte.example|blog.cafe-latte.example
    124 news.harbour-times.example|news.harbour-times.example
    128 shop.kiwi-crafts.example|lb-07.hostlantern.example
```

- **Three different sites** use the same address, which is common on shared hosting. So if a firewall log only shows `198.18.79.33`, **you can't say from the IP alone which site was visited**. You need passive DNS to show which name that PC asked for just before.
- `shop.kiwi-crafts.example` reaches the address through a **CNAME** (`lb-07.hostlantern.example`). The record name column only shows `lb-07…`; the name the user actually asked for is in the query name column.

### 7.4 Widening to a `/24`, to the allocation block, to the organisation { #netblocks }

How far should you widen the search to find related addresses? I tried the same `/24`, then the block the company was actually allocated, then every block the company (its ASN) holds. For the organisation's address table I used `asn-lab.csv`, made up for the lab.

??? example "netsum412.py (counts answer records by CIDR block or by organisation)"
    ```python
    #!/usr/bin/env python3
    """netsum412.py: count passive-DNS answer records (and distinct query names) that fall inside a CIDR block,
    or inside every prefix an organisation holds according to a prefix table (CSV: prefix,asn,org).
      python3 netsum412.py cidr 198.18.79.0/24 FILES...      python3 netsum412.py org AS64512 asn-lab.csv FILES..."""
    import sys, ipaddress, csv
    mode = sys.argv[1]
    if mode == 'cidr':
        nets, files = [ipaddress.ip_network(sys.argv[2])], sys.argv[3:]
    else:
        nets = [ipaddress.ip_network(r['prefix']) for r in csv.DictReader(open(sys.argv[3])) if r['asn'] == sys.argv[2]]
        files = sys.argv[4:]
    recs, names = 0, {}
    for fn in files:
        for line in open(fn):
            f = line.rstrip('\n').split('|')
            if f[7] not in ('A', 'AAAA'): continue
            ip = ipaddress.ip_address(f[8])
            if any(ip in n for n in nets):
                recs += 1; names.setdefault(f[4], set()).add(f[8])
    print(f'{recs} answer records, {len(names)} query names in {", ".join(map(str, nets))}')
    for n in sorted(names): print(f'  {n:<30} {", ".join(sorted(names[n]))}')
    ```

**(Hands-on output)**

```text
$ find . -name '*.pdns' -print0 | xargs -0 netsum412.py cidr 198.18.79.0/24
503 answer records, 4 query names in 198.18.79.0/24
  blog.cafe-latte.example        198.18.79.33
  docs.tiny-wiki.example         198.18.79.140
  news.harbour-times.example     198.18.79.33
  shop.kiwi-crafts.example       198.18.79.33
$ find . -name '*.pdns' -print0 | xargs -0 netsum412.py cidr 198.18.64.0/18
724 answer records, 6 query names in 198.18.64.0/18
  blog.cafe-latte.example        198.18.79.33
  docs.tiny-wiki.example         198.18.79.140
  files.paper-boat.example       198.18.102.7
  news.harbour-times.example     198.18.79.33
  shop.kiwi-crafts.example       198.18.79.33
  status.hostlantern.example     198.18.64.10
$ cat ../asn-lab.csv
prefix,asn,org
198.18.64.0/18,AS64512,HostLantern
203.0.113.48/28,AS64512,HostLantern
198.51.100.128/26,AS64513,CodeHub
203.0.113.80/28,AS64514,CDNHost
$ find . -name '*.pdns' -print0 | xargs -0 netsum412.py org AS64512 ../asn-lab.csv
753 answer records, 8 query names in 198.18.64.0/18, 203.0.113.48/28
  blog.cafe-latte.example        198.18.79.33
  docs.tiny-wiki.example         198.18.79.140
  files.paper-boat.example       198.18.102.7
  news.harbour-times.example     198.18.79.33
  ns1.hostlantern.example        203.0.113.53
  ns2.hostlantern.example        203.0.113.54
  shop.kiwi-crafts.example       198.18.79.33
  status.hostlantern.example     198.18.64.10
```

| Scope | Records | Names | What drops out or gets added |
| --- | --- | --- | --- |
| `198.18.79.0/24` | 503 | 4 | A `/24` is just a convention with nothing to do with real allocations. Other addresses belonging to the same company are missed. |
| `198.18.64.0/18` (allocation block) | 724 | 6 | Adds `files.paper-boat.example` and `status.hostlantern.example`. |
| `AS64512` (all of the organisation's blocks) | 753 | 8 | Adds the company's **name servers** (`ns1`, `ns2`, `203.0.113.53–54`). Name servers are often kept outside the main block for resilience. |

!!! warning "Address ownership depends on the source and the date"
    In a real investigation you'd find the allocation block with `whois` and the organisation with a GeoIP/ASN database (such as MaxMind GeoLite2 ASN). But after takeovers, mergers or address moves, **WHOIS records and ASN databases can disagree**. Note which source you used and **as at what date**. The lab's `asn-lab.csv` is invented for illustration (`198.18.0.0/15` is reserved for benchmarking and `AS64512` is a private-use ASN).

### 7.5 A pattern spread across files: a cluster of NXDOMAINs { #nxdomain }

Patterns that are easy to miss one file at a time show up once the results are combined. I counted NXDOMAIN (no such name) lines by date and client.

**(Hands-on output)**

```text
$ find . -name '*.pdns' -print0 | xargs -0 cat | awk -F'|' '$4=="NXDOMAIN" {print strftime("%Y-%m-%d", $1, 1), $2}' | sort | uniq -c | sort -rn | head -5
     63 2026-12-04 10.20.3.17
$ find . -name '*.pdns' -print0 | xargs -0 cat | awk -F'|' '$4=="NOERROR"' | cut -d'|' -f2,5 | sort -u | cut -d'|' -f2 | sort | uniq -c | awk '$1==1'
      1 ggesuybnxfukpd.example
      1 ns1.hostlantern.example
      1 ns2.hostlantern.example
$ command grep -rh '|ggesuybnxfukpd.example|' --include='*.pdns' . 
1796380347.276391000|10.20.3.17|10.20.3.1|NOERROR|ggesuybnxfukpd.example|A|ggesuybnxfukpd.example|A|192.0.2.201|60
$ command grep -rh '|192.0.2.201|' --include='*.pdns' . | wc -l
1
```

- `strftime(format, time, 1)` in the first command gives the UTC date. It's available in this environment's mawk 1.3.4 and in gawk, but older awks may not have it.
- Across both days, all 63 NXDOMAINs came from **one branch PC, `10.20.3.17`, on 4 December 2026**.
- The second command finds "names **only one client** asked for (and got an answer to)". Leaving aside `ns1` and `ns2`, which only the head-office DNS server asks for (section 7.4), what remains is the one answer `10.20.3.17` got: **`ggesuybnxfukpd.example` → `192.0.2.201`**.
- Asking for dozens of unreadable names in a row until one resolves is the classic footprint of a program that generates names by a fixed rule to find somewhere to call home (a **DGA**, domain generation algorithm). The next step is the actual traffic between `10.20.3.17` and `192.0.2.201` (flow records, proxy logs, the full pcaps for that hour).

!!! tip "Batch results give you a good first question, fast"
    Passive DNS alone can't tell you whether a connection was made. But across thousands of files it picks out **where to look first** in seconds. After that, narrow down to the original pcaps for that window and dig in, as in Lessons 4.9 and 4.11.

## 8. Making the results easy to load into a search platform { #json }

The line format is great for grep and awk, but at volume a search platform such as the Elastic Stack (Lesson 2.13) is easier. Converting to **JSON Lines** with named fields means most tools can read it straight away.

**(Hands-on output)**

```text
$ head -1 hq-core/eth2/20261203T0100Z.pdns | python3 -c "import sys,json; k='ts client server rcode query qtype rrname rrtype answer ttl'.split(); [print(json.dumps(dict(zip(k,l.rstrip().split('|'))))) for l in sys.stdin]"
{"ts": "1796259612.014957000", "client": "10.10.6.30", "server": "10.10.1.53", "rcode": "NOERROR", "query": "news.harbour-times.example", "qtype": "A", "rrname": "news.harbour-times.example", "rrtype": "A", "answer": "198.18.79.33", "ttl": "300"}
```

!!! info "[Supplement] Keep the time as a UTC number"
    `ts` is epoch seconds in UTC. It's safest not to convert time zones when loading; convert only when displaying (Lessons 1.11 and 3.5). tshark 4.2.2 in this lab printed epoch time to nanosecond precision (`.452985000`), so check the date format settings on the receiving side first.

## 9. What to keep when you're done { #provenance }

When processing finishes, build a hash manifest of the results and confirm **the originals haven't changed**.

**(Hands-on output)**

```text
$ find . -type f ! -name '*.log' -print0 | sort -z | xargs -0 sha256sum > ../derived_manifest.sha256; wc -l ../derived_manifest.sha256
290 ../derived_manifest.sha256
$ (cd ../source_evidence/pcaps && find . -type f -print0 | sort -z | xargs -0 sha256sum) > ../source_manifest.sha256; wc -l ../source_manifest.sha256
145 ../source_manifest.sha256
$ (cd ../source_evidence/pcaps && sha256sum -c --quiet ../../source_manifest.sha256) && echo 'source files unchanged'
source files unchanged
```

Records to keep:

- The source manifest (`source_manifest.sha256`) and the results manifest (`derived_manifest.sha256`)
- **The script itself** (in version control, or with its hash) and the tool versions (tshark 4.2.2 and so on)
- `run.log` (what was processed and skipped), `errors.log` (what was incomplete) and `inventory.csv` (the evidence scope)
- The commands used for analysis (like the ones on this page, alongside their output)

With all that in place, every number in the report can be traced back **from original file → script → line of output**.

## 10. Summary { #summary }

- The more files there are, the more manual work leads to gaps and inconsistencies. Have **one script run the same commands on every file**.
- Keep originals **read-only** and results separate **in a mirror of the source tree**. Confirm with the source hashes at the end that nothing changed.
- Protect **names with spaces** with `find -print0 | xargs -0` and `"$variable"`. `$(find …)` quietly drops files.
- tshark and capinfos read **`.gz` and pcapng as they are**. Cut-short files are read as far as possible with a warning, so **collect and check** the warnings.
- Skipping existing results makes the script **safe to re-run**, and `xargs -P` runs it **in parallel**. If you change a task, delete its results and run it again.
- Passive DNS line counts aren't lookup counts. Separate out **answer record counts, duplicates across sensors and sources, and the DNS server's own upstream lookups**.
- One IP can carry several names, and widening from a `/24` → allocation block → organisation (ASN) changes what you see. Note the source and the date it applies to.
- Combined results reveal **patterns no single file shows**, such as a cluster of NXDOMAINs.

## Review questions { #review }

**Question 1. (Spaces and missing files)** `cat $(find . -name '*.pdns') | wc -l` gave 7,488 and `find . -name '*.pdns' -print0 | xargs -0 cat | wc -l` gave 7,505. What's different, and which is right?

??? success "Answer and explanation"
    The second one. The shell **splits** the output of `$(find …)` **on spaces** before passing it on as arguments, so `laptop capture 10.10.6.27.pdns` became three non-existent file names and 17 lines went missing. `-print0` and `xargs -0` separate names with null characters, so a name with spaces goes through in one piece. There was an error message, but in the middle of a pipeline it's easy to miss.

**Question 2. (Re-running)** The power went out halfway through processing. How do you carry on? And if you changed the script to add one more field to the `pdns` task, what do you need to do?

??? success "Answer and explanation"
    Just **run the same command again**. Results that exist and are newer than their source are skipped, and only what's left gets processed. Results are written to `.tmp` and renamed when finished, so a half-written file is never treated as done. If you've changed what a task does, though, the old results will still be there and get skipped, so **delete that task's result files (`*.pdns`)** and run it again. That way every result is produced the same way.

**Question 3. (Lines versus lookups)** There are 568 lines for `git.codehub.example`. What's wrong with writing "this name was looked up 568 times"?

??? success "Answer and explanation"
    Three things need separating. ① Every response holds two A records, so **one lookup is two lines** (279 when grouped by time and client). ② 48 of those are the head-office DNS server **asking outside because the name wasn't cached** (`hq-edge`), which is the next step of a PC's lookup, not a new one. ③ The lookups in the hand-made capture are also in the core sensor's files with the same times, so they're **duplicates** (grouping by time and client folds them together). The PCs themselves made 231 lookups.

**Question 4. (Address ranges)** To widen the search around `198.18.79.33` you searched `198.18.79.0/24`. What might you miss, and how do you fill the gap?

??? success "Answer and explanation"
    A `/24` is just a conventional unit, so you'd miss the company's other addresses (`198.18.102.7`, `198.18.64.10`). Find the **real allocation block** (`198.18.64.0/18`) with `whois` or similar and widen to that, then widen again **by organisation (ASN)** to pick up the name servers outside the main block (`203.0.113.53–54`). WHOIS and ASN databases can disagree, so record the source and the date it applies to.

**Question 5. (Finding patterns)** Across two days of results, 63 NXDOMAINs clustered on one PC, and there was one name only that PC asked for and got an answer to. What can you say from this, and what can't you say? What do you look at next?

??? success "Answer and explanation"
    You can say that during the 10:00 hour (UTC) on 4 December 2026, `10.20.3.17` asked for dozens of unreadable names in a row and only one (`ggesuybnxfukpd.example`) resolved, to `192.0.2.201`: the classic shape of a program using a DGA. You can't say from DNS alone whether it **actually talked to** that address or what was exchanged. Next, look at the `branch-gw` original pcaps for that hour for sessions with `192.0.2.201`, plus flow records, proxy and firewall logs, and the PC itself.

## References { #references }

- Tools used in the lab environment: bash 5, GNU findutils (`find`, `xargs`), mawk 1.3.4, tshark and capinfos 4.2.2, Python 3.13, scapy 2.8.0. Outputs were captured in the early hours of 14 December 2026 (KST).
- Address ranges: [RFC 5737](https://www.rfc-editor.org/rfc/rfc5737) (IPv4 addresses for documentation), `198.18.0.0/15` from [RFC 2544](https://www.rfc-editor.org/rfc/rfc2544) (benchmarking), [RFC 6996](https://www.rfc-editor.org/rfc/rfc6996) (private-use ASNs).
- In this series: [Lesson 1.14](../part-1/working-environment-tips.md) (loops, `xargs` and compressed files), [Lesson 2.13](../part-2/elastic-stack-sof-elk.md) (the Elastic Stack), [Lesson 4.4](lab-phishing-smtp.md) (tshark-based passive DNS), [Lesson 4.8](cli-tools.md) (command-line tools), [Lesson 4.9](cli-intrusion-lab.md) (command-line intrusion analysis), [Lesson 4.11](arkime-lab.md) (handling duplicates from two sensors).

!!! note "About this page"
    These are personal study notes, rewritten in my own words from a range of learning materials. The lab captures and scripts were built exactly as shown on this page, and the outputs come from my own runs in this environment. The case, names, addresses and organisations are fictional.
