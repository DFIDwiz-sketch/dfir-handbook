---
title: "4.12강 — 실습: 여러 pcap 파일을 한 번에 처리하기(반복 처리 스크립트와 패시브 DNS)"
tags:
  - training
  - network-forensics
  - cli
  - lab
---

# 4.12강 — 실습: 여러 pcap 파일을 한 번에 처리하기 { #batch-processing-lab }

!!! abstract "이번 회차의 범위"
    - 센서 여러 대가 남긴 **수백·수천 개의 pcap**에 같은 명령을 빠짐없이, 같은 방식으로 돌리는 방법
    - 원본은 읽기만 하고, 결과는 **원본과 같은 폴더 구조**로 따로 모으는 **반복 처리 스크립트** 만들기
    - 실제 증거 폴더의 지저분함 다루기: **gzip으로 압축된 파일, pcapng, 중간에 잘린 파일, 공백이 든 파일 이름**
    - **병렬 처리**(`xargs -P`), **다시 돌려도 안전한**(이미 한 일은 건너뛰는) 구조, **오류 기록**과 **해시 목록**
    - 결과물로 **패시브 DNS** 기록을 만들고, 여러 파일에 걸쳐 묻고 답하기: 레코드 수와 실제 조회 수의 차이, IP 주소 → 이름, `/24`와 실제 할당 블록과 조직(ASN) 단위 검색의 차이, NXDOMAIN 몰림
    - 결과를 Elastic Stack 같은 검색 플랫폼에 넣기 좋은 JSON 줄 형식으로 바꾸기

!!! note "실습 환경과 표기"
    이 작업 환경(Ubuntu 24.04, CPU 4개)에서 파이썬 3.13·scapy 2.8.0으로 캡처를 만들고, bash 5, GNU findutils(`find`·`xargs`), tshark·capinfos 4.2.2로 처리했어요. **(직접 실행 결과)** 는 2026-12-14 새벽(KST)에 얻었습니다. 사례는 **(가상 사례)** 이고 이름·주소·조직은 모두 지어낸 것이에요. 4.8강·4.9강의 명령줄 도구와 1.14강의 반복문·`xargs` 요령을 전제로 해요.

## 1. 왜 반복 처리가 필요한가 { #why }

파일 몇 개라면 명령을 하나씩 쳐도 돼요. 하지만 센서가 한 시간마다 파일을 새로 만들면, 센서 세 대에 이틀만 모아도 144개, 한 달이면 2,000개가 넘어요. 실제 사건에서는 **수만 개**도 흔해요. 이때 손으로 하나씩 처리하면:

- **빠뜨려요.** 어느 파일을 했고 어느 파일을 안 했는지 놓치기 쉬워요.
- **방식이 달라져요.** 중간에 옵션 하나를 바꾸면 앞뒤 결과를 합칠 수 없어요.
- **설명할 수 없어요.** 나중에 "이 숫자는 어떤 파일에 어떤 명령을 돌린 결과인가"에 답하기 어려워요.

그래서 **하나의 스크립트가 폴더 전체를 훑으며 모든 파일에 같은 명령을 돌리고, 결과를 일정한 자리에 남기도록** 만들어 두는 게 좋아요. 이 강의에서는 그런 스크립트를 직접 만들고, 그 결과로 여러 날짜·여러 센서에 걸친 질문에 답해 봐요.

## 2. 상황과 실습 데이터 { #situation }

**(가상 사례)** 사건 **`case-2026-412`** 로 센서 세 대의 이틀치(2026-12-03–04, UTC) 캡처를 넘겨받았어요. 이번에는 DNS만 담긴 캡처예요. 패시브 DNS 기록을 만들어 "누가 언제 어떤 이름을 물었고 어떤 답을 받았는지"를 정리하는 게 목표예요.

- **`hq-core/eth2`**: 본사 PC(`10.10.6.x`) ↔ 본사 DNS 서버(`10.10.1.53`)
- **`hq-edge/eth1`**: 본사 DNS 서버 ↔ 바깥 상위 DNS 서버(`192.0.2.53`). 본사 DNS가 캐시에 없는 이름을 바깥에 물을 때만 보여요.
- **`branch-gw/eth0`**: 지점 PC(`10.20.3.x`) ↔ 지점 DNS 서버(`10.20.3.1`)
- **`manual-exports/`**: 누군가 본사 PC `10.10.6.27`에서 직접 떠서 복사해 둔 캡처 하나

??? note "실습 데이터의 구성(답이 들어 있으니 실습 뒤에 펼쳐 보세요)"
    - 센서마다 1시간짜리 파일 48개(`20261203T0000Z` … `20261204T2300Z`). 근무 시간(KST 08–18시)에 조회가 많아요.
    - 지저분함: `hq-edge`의 첫날 파일 24개는 **gzip 압축**(`.pcap.gz`), `branch-gw`는 둘째 날부터 **pcapng**(센서 업그레이드), `hq-core`의 `20261204T1300Z.pcap`은 **중간에 잘림**(센서 재부팅), 수동 캡처 파일 이름에 **공백**이 있어요.
    - 이름: 사내(`*.corp.example`, SRV, PTR), 뉴스·날씨·업무 서비스, 개발 서비스(`git.codehub.example`은 **A 레코드 2개**), 호스팅 업체 HostLantern의 사이트들(세 이름이 **같은 IP** `198.18.79.33`을 공유, 같은 회사의 다른 주소들, 이름 서버는 회사의 주 블록 **밖**에 있음)
    - 2026-12-04 10:00–10:40(UTC)에 지점 PC `10.20.3.17`이 지어낸 듯한 이름 64개를 묻고, 63개가 NXDOMAIN, 하나만 `192.0.2.201`로 풀려요.
    - 수동 캡처의 조회는 `hq-core` 센서에도 똑같이 잡혀 있어요.

??? example "mk412.py (세 센서의 이틀치 캡처 만들기, scapy 필요)"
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

## 3. 받은 폴더부터 살펴보기 { #survey }

처리하기 전에 **무엇이 몇 개, 어떤 형식으로** 있는지부터 봐요. 원본 폴더는 실수로 바꾸지 않도록 쓰기 권한을 먼저 없앴어요(`chmod -R a-w source_evidence`).

**(직접 실행 결과)**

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

- 센서마다 48개, 수동 캡처 1개로 모두 145개예요.
- 확장자가 **세 가지**(`.pcap`, `.pcap.gz`, `.pcapng`)예요. 스크립트가 셋 다 찾아야 해요. 다행히 tshark·capinfos는 gzip으로 압축된 캡처와 pcapng를 **그대로** 읽어요. 압축을 풀어 사본을 만들 필요가 없어요.

### 3.1 공백이 든 파일 이름 { #quoting }

`for f in $(find …)`는 흔히 쓰는 모양이지만, 셸이 결과를 **공백에서 잘라** 버려요.

**(직접 실행 결과)**

```text
$ for f in $(find source_evidence/pcaps/manual-exports -type f); do echo "[$f]"; done
[source_evidence/pcaps/manual-exports/laptop]
[capture]
[10.10.6.27.pcap]

$ find source_evidence/pcaps/manual-exports -type f -print0 | while IFS= read -r -d "" f; do echo "[$f]"; done
[source_evidence/pcaps/manual-exports/laptop capture 10.10.6.27.pcap]
```

파일 하나가 세 조각이 됐어요. 이 상태로 처리하면 그 파일은 "없는 파일"이 되어 조용히 빠져요. **`find -print0`와 `xargs -0`**(또는 `read -d ""`)처럼 이름을 널 문자로 구분해 넘기고, 변수는 항상 **`"$f"`처럼 따옴표**로 감싸요. 아래 스크립트도 그렇게 만들었어요.

## 4. 반복 처리 스크립트 설계 { #design }

스크립트를 만들 때 지킨 원칙이에요.

| 원칙 | 이유와 방법 |
| --- | --- |
| **원본은 읽기만** | 원본 폴더와 결과 폴더를 나눠요(`SRC_ROOT`, `OUT_ROOT`). 원본은 쓰기 권한을 없애 두고, 끝나면 해시로 바뀌지 않았음을 확인해요. |
| **폴더 구조를 그대로** | 결과를 원본과 같은 하위 폴더에 같은 이름(확장자만 다르게)으로 써요. 결과 한 줄을 보면 어느 원본에서 왔는지 바로 알 수 있어요. |
| **작업을 나눠서** | 파일마다 할 일을 `TASKS`로 골라요(`inventory`, `pdns`, `http` …). 새 작업은 `case` 블록 하나만 더하면 돼요. |
| **다시 돌려도 안전하게** | 결과 파일이 있고 원본보다 새것이면 건너뛰어요. 중간에 멈춰도 다시 돌리면 남은 것만 해요. 결과는 `.tmp`에 쓴 뒤 끝나면 이름을 바꿔서, 반쯤 쓴 파일이 "완료"로 보이지 않게 해요. |
| **오류를 모아서** | 도구가 내는 경고를 파일 이름과 함께 `errors.log`에 모아요. 처리 기록은 `run.log`에 남겨요. |
| **병렬로** | `xargs -P`로 동시에 여러 파일을 처리해요. 파일마다 결과 파일이 따로라 서로 부딪히지 않아요. |

??? example "pcapbatch.sh (반복 처리 스크립트)"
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

??? example "pdns412.py (tshark 출력을 패시브 DNS 줄로 바꾸기)"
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

스크립트 안에서 쓸 수 있는 변수는 이래요. 예를 들어 원본이 `source_evidence/pcaps/hq-edge/eth1/20261203T0000Z.pcap.gz`라면:

| 변수 | 값 |
| --- | --- |
| `src_file` | `…/source_evidence/pcaps/hq-edge/eth1/20261203T0000Z.pcap.gz` |
| `directory` | `hq-edge/eth1` |
| `filename` | `20261203T0000Z.pcap.gz` |
| `stem` | `20261203T0000Z` |
| `out` | `…/derived_evidence/hq-edge/eth1` |

패시브 DNS 한 줄의 형식은 `시각|클라이언트|서버|응답코드|질의이름|질의유형|레코드이름|레코드유형|답|TTL`이에요. **응답의 답 레코드 하나마다 한 줄**이고, 답이 없는 응답(NXDOMAIN 등)도 한 줄로 남겨요. 4.4강에서 만든 tshark 기반 방식을 반복 처리에 맞게 다듬은 거예요.

!!! info "[보충] 전용 패시브 DNS 도구와의 차이"
    `passivedns` 같은 전용 도구는 레코드를 시간 창 안에서 **합쳐서**(같은 질의·답이 반복되면 개수만 올림) 기록하고, 이름 끝에 루트를 뜻하는 점(`example.com.`)을 붙이는 경우가 많아요. 이 강의의 형식은 **응답 하나하나를 그대로** 남기고 끝의 점을 붙이지 않아요. 어떤 도구의 결과든 검색할 때는 **그 도구의 기록 방식**(합치는지, 점이 붙는지, 답이 없는 응답을 남기는지)을 먼저 확인해요.

## 5. 돌리기: 한 줄씩, 그리고 병렬로 { #run }

먼저 한 번에 한 파일씩(`JOBS=1`) 돌렸어요.

**(직접 실행 결과)**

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

145개 파일에 작업 두 개씩, 290개 작업이 약 29초 걸렸어요. 결과 폴더를 지우고 이번에는 동시에 네 개씩(`JOBS=4`) 돌렸어요. 이어서 같은 명령을 한 번 더 돌려 봤어요.

**(직접 실행 결과)**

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

- CPU 4개에서 **약 9초**로 줄었어요. 이번 파일들은 작아서 도구를 띄우는 시간이 대부분이라 병렬의 효과가 컸어요. 파일이 크면 **디스크 읽기 속도**가 먼저 한계가 되니, CPU 수만큼 무조건 늘리기보다 몇 단계로 시험해 보고 정해요.
- 다시 돌리니 290개가 모두 **건너뛰기(SKIP)** 됐어요. 그래서 처리 도중 멈추거나 파일이 새로 들어와도 같은 명령을 다시 돌리면 돼요. 반대로 **작업 내용을 바꿨다면**(옵션 추가 등) 그 작업의 결과 파일을 지우고 다시 돌려야 해요. 안 그러면 옛 결과가 그대로 남아요.

### 5.1 오류 기록 확인 { #errors }

**(직접 실행 결과)** `errors.log`

```text
hq-core/eth2/20261204T1300Z.pcap: capinfos: An error occurred after reading 24 packets from "source_evidence/pcaps/hq-core/eth2/20261204T1300Z.pcap".
hq-core/eth2/20261204T1300Z.pcap: capinfos: The file "source_evidence/pcaps/hq-core/eth2/20261204T1300Z.pcap" appears to have been cut short in the middle of a packet.
hq-core/eth2/20261204T1300Z.pcap:   (will continue anyway, checksums might be incorrect)
hq-core/eth2/20261204T1300Z.pcap: tshark: The file "source_evidence/pcaps/hq-core/eth2/20261204T1300Z.pcap" appears to have been cut short in the middle of a packet.
```

`hq-core/eth2/20261204T1300Z.pcap`이 **마지막 패킷 중간에서 잘렸다**는 경고예요. 두 도구 모두 읽을 수 있는 데까지 읽고 계속했어요. 이건 지울 일이 아니라 **기록할 일**이에요. 보고서에 "이 시간대 코어 센서 파일은 13:32(UTC) 이후가 잘려 있다"고 적고, 그 구간의 결론은 다른 센서로 보완해요.

!!! warning "오류 기록을 꼭 열어 봐요"
    반복 처리에서 가장 위험한 건 **조용한 실패**예요. 수천 줄 중 몇 개 파일이 읽히지 않아도 전체 결과는 그럴듯해 보여요. 그래서 스크립트가 도구의 경고를 버리지 않고 모으게 했어요. 이 환경처럼 root로 실행하면 tshark가 "Running as user root…"라는 안내를 매번 내는데, 이건 실제 문제와 섞이지 않도록 걸렀어요.

## 6. 목록(inventory)으로 증거 범위 확인 { #inventory }

`inventory` 작업은 파일마다 형식, 패킷 수, 첫·마지막 패킷 시각, SHA-256을 한 줄로 남겨요. 이걸 하나의 CSV로 모으면 **증거 목록**이 돼요.

**(직접 실행 결과)**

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

- 전체 145개 파일, 12,258개 패킷, 2026-12-03 00:00 – 12-04 23:59(UTC)예요.
- 센서마다 **48개 시간대 파일이 모두 있어요**. 빠진 시간대가 있으면 그 구간은 "기록 없음"이지 "활동 없음"이 아니에요. 이 확인을 먼저 해 두면 나중에 "그 시간에 아무 일도 없었다"는 잘못된 결론을 막을 수 있어요.
- 해시는 **디스크에 있는 그대로의 파일** 기준이에요. `.pcap.gz`는 압축된 파일의 해시예요. 원본 목록의 해시와 같은 기준이어야 비교할 수 있어요.

## 7. 패시브 DNS로 묻고 답하기 { #pdns }

### 7.1 얼마나 만들었나 { #counts }

**(직접 실행 결과)**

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

세 번째 명령을 보세요. `cat $(find …)`가 공백이 든 파일 이름을 잘라 **수동 캡처의 17줄이 빠진 7,488줄**을 냈어요(위의 폴더별 합계는 3,208 + 1,078 + 3,202 + 17 = 7,505). 오류 메시지가 나오긴 했지만, 출력을 다른 명령으로 넘기는 중이었다면 눈치채지 못했을 거예요. 네 번째 명령처럼 `-print0 | xargs -0`로 넘기면 7,442 + 63 = **7,505줄**로 맞아요.

### 7.2 "몇 번 조회했나"와 "몇 줄인가"는 달라요 { #records-vs-queries }

`git.codehub.example`을 몇 번 조회했는지 세어 봤어요.

**(직접 실행 결과)**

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

- 줄 수는 **568**이지만, 시각과 클라이언트로 묶으면 **279번의 조회**예요. 이 이름은 답에 A 레코드가 **2개**씩 들어 있어서, 응답 하나가 두 줄이 됐어요.
- 279번 중 **48번은 본사 DNS 서버(`10.10.1.53`)가 바깥에 물은 것**이에요(`hq-edge`). 이건 PC의 조회가 캐시에 없을 때 생긴 **같은 조회의 다음 단계**라, PC가 직접 한 조회 수(231)에 더하면 안 돼요.
- 수동 캡처의 줄(10줄)은 `hq-core`에도 **똑같은 시각으로** 들어 있어서, 시각과 클라이언트로 묶을 때 자연스럽게 하나로 합쳐졌어요. 여러 출처를 합칠 때는 **같은 사건이 두 번 기록됐을 가능성**을 늘 생각해요(4.11강의 두 센서와 같은 문제예요).

### 7.3 IP 주소 하나에 이름이 여럿 { #ip-to-names }

`198.18.79.33`이라는 주소가 어떤 이름의 답으로 나왔는지 봤어요. 다섯 번째 칸(질의 이름)과 일곱 번째 칸(레코드 이름)을 함께 봐요.

**(직접 실행 결과)**

```text
$ command grep -rh '|198.18.79.33|' --include='*.pdns' . | cut -d'|' -f5,7 | sort | uniq -c
    135 blog.cafe-latte.example|blog.cafe-latte.example
    124 news.harbour-times.example|news.harbour-times.example
    128 shop.kiwi-crafts.example|lb-07.hostlantern.example
```

- **세 개의 다른 사이트**가 같은 주소를 써요. 공유 호스팅에서는 흔한 일이에요. 그래서 방화벽 기록에 `198.18.79.33`만 남아 있다면 **어느 사이트에 갔는지는 IP만으로 단정할 수 없어요.** 패시브 DNS로 "그 시각 직전에 그 PC가 어떤 이름을 물었는지"를 함께 봐야 해요.
- `shop.kiwi-crafts.example`은 **CNAME**(`lb-07.hostlantern.example`)을 거쳐 이 주소에 닿아요. 레코드 이름만 보면 `lb-07…`만 보이고, 사용자가 실제로 입력한 이름은 질의 이름 칸에 있어요.

### 7.4 `/24`로 넓히기, 할당 블록으로 넓히기, 조직으로 넓히기 { #netblocks }

관련된 주소를 더 찾으려면 어디까지 넓힐까요? 같은 `/24`, 그 회사가 실제로 받은 주소 블록, 그 회사(ASN)가 가진 모든 블록으로 차례로 넓혀 봤어요. 조직별 주소 표는 실습용으로 만든 `asn-lab.csv`를 썼어요.

??? example "netsum412.py (CIDR 또는 조직 단위로 답 레코드 세기)"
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

**(직접 실행 결과)**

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

| 범위 | 레코드 | 이름 | 빠지거나 더해진 것 |
| --- | --- | --- | --- |
| `198.18.79.0/24` | 503 | 4 | `/24`는 관례일 뿐 실제 할당과 상관없어요. 같은 회사의 다른 주소가 빠져요. |
| `198.18.64.0/18` (할당 블록) | 724 | 6 | `files.paper-boat.example`, `status.hostlantern.example`이 더해져요. |
| `AS64512` (조직의 모든 블록) | 753 | 8 | 회사의 **이름 서버**(`ns1`·`ns2`, `203.0.113.53–54`)가 더해져요. 이름 서버는 장애에 대비해 주 블록 밖에 두는 경우가 많아요. |

!!! warning "주소 소유 정보는 시점과 출처에 따라 달라요"
    실제 조사에서는 `whois`로 할당 블록을, GeoIP/ASN 데이터베이스(예: MaxMind GeoLite2 ASN)로 조직을 찾아요. 그런데 회사가 인수·합병되거나 주소를 옮기면 **WHOIS 기록과 ASN 데이터베이스가 서로 다르게** 말하기도 해요. 어떤 출처를, **언제 기준으로** 썼는지 함께 적어요. 이 실습의 `asn-lab.csv`는 설명용으로 지어낸 표예요(`198.18.0.0/15`는 시험용, `AS64512`는 사설용으로 예약된 번호예요).

### 7.5 여러 파일에 흩어진 패턴: NXDOMAIN 몰림 { #nxdomain }

파일 하나씩 보면 놓치기 쉬운 패턴도, 결과를 모으면 보여요. 응답 코드가 NXDOMAIN(없는 이름)인 줄을 날짜와 클라이언트별로 세어 봤어요.

**(직접 실행 결과)**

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

- 첫 명령의 `strftime(형식, 시각, 1)`은 UTC 날짜를 내요. 이 환경의 mawk 1.3.4와 gawk에는 있지만 오래된 awk에는 없을 수 있어요.
- 이틀 동안 NXDOMAIN 63건이 **모두 2026-12-04 하루, 지점 PC `10.20.3.17` 한 대**에서 나왔어요.
- 두 번째 명령은 "**딱 한 클라이언트만** 물은(그리고 답을 받은) 이름"을 찾아요. 본사 DNS 서버만 묻는 `ns1`·`ns2`(위 7.4절)를 빼면, `10.20.3.17`이 받은 **`ggesuybnxfukpd.example` → `192.0.2.201`** 하나가 남아요.
- 사람이 읽기 어려운 이름을 수십 개 연달아 묻다가 하나만 풀리는 모양은, 미리 정해진 규칙으로 이름을 만들어 연락할 곳을 찾는 프로그램(**DGA**, 도메인 생성 알고리즘)의 전형적인 흔적이에요. 다음 조사는 `10.20.3.17`과 `192.0.2.201` 사이의 실제 통신(플로 기록, 프록시 로그, 같은 시간대 pcap 전체)이에요.

!!! tip "반복 처리 결과는 '첫 질문'을 빠르게 만들어 줘요"
    패시브 DNS만으로는 연결이 실제로 이뤄졌는지 몰라요. 하지만 수천 개 파일에서 **어디를 먼저 볼지**를 몇 초 만에 골라 줘요. 그다음은 4.9강·4.11강처럼 해당 시간대의 원본 pcap을 좁혀서 깊게 보면 돼요.

## 8. 결과를 검색 플랫폼에 넣기 좋게 { #json }

줄 형식은 grep·awk로 다루기 좋지만, 양이 많아지면 Elastic Stack(2.13강) 같은 검색 플랫폼에 넣는 편이 편해요. 필드 이름을 붙인 **JSON 줄(JSON Lines)** 로 바꾸면 대부분의 도구가 바로 읽어요.

**(직접 실행 결과)**

```text
$ head -1 hq-core/eth2/20261203T0100Z.pdns | python3 -c "import sys,json; k='ts client server rcode query qtype rrname rrtype answer ttl'.split(); [print(json.dumps(dict(zip(k,l.rstrip().split('|'))))) for l in sys.stdin]"
{"ts": "1796259612.014957000", "client": "10.10.6.30", "server": "10.10.1.53", "rcode": "NOERROR", "query": "news.harbour-times.example", "qtype": "A", "rrname": "news.harbour-times.example", "rrtype": "A", "answer": "198.18.79.33", "ttl": "300"}
```

!!! info "[보충] 시각은 UTC 숫자 그대로"
    `ts`는 UTC 기준 epoch 초예요. 넣을 때 시간대를 바꾸지 말고, 화면에서 보여 줄 때만 바꾸는 게 안전해요(1.11강·3.5강). 이 실습의 tshark 4.2.2는 epoch를 나노초 자리까지(`.452985000`) 찍었어요. 받는 쪽의 날짜 형식 설정을 먼저 확인해요.

## 9. 끝나고 남길 것 { #provenance }

처리가 끝나면 결과물의 해시 목록을 만들고, **원본이 바뀌지 않았는지** 확인해요.

**(직접 실행 결과)**

```text
$ find . -type f ! -name '*.log' -print0 | sort -z | xargs -0 sha256sum > ../derived_manifest.sha256; wc -l ../derived_manifest.sha256
290 ../derived_manifest.sha256
$ (cd ../source_evidence/pcaps && find . -type f -print0 | sort -z | xargs -0 sha256sum) > ../source_manifest.sha256; wc -l ../source_manifest.sha256
145 ../source_manifest.sha256
$ (cd ../source_evidence/pcaps && sha256sum -c --quiet ../../source_manifest.sha256) && echo 'source files unchanged'
source files unchanged
```

남겨 둘 기록:

- 원본 목록(`source_manifest.sha256`)과 결과 목록(`derived_manifest.sha256`)
- 실행한 **스크립트 자체**(버전 관리하거나 해시를 남겨요)와 도구 버전(tshark 4.2.2 등)
- `run.log`(무엇을 처리하고 건너뛰었는지), `errors.log`(무엇이 불완전했는지), `inventory.csv`(증거 범위)
- 분석에 쓴 명령(이 페이지의 명령처럼 결과와 함께)

이렇게 해 두면 보고서의 숫자 하나하나를 **원본 파일 → 스크립트 → 결과 줄**로 되짚을 수 있어요.

## 10. 정리 { #summary }

- 파일이 많을수록 손 작업은 빠뜨림과 불일치를 낳아요. **하나의 스크립트가 같은 명령을 모든 파일에** 돌리게 해요.
- 원본은 **읽기 전용**, 결과는 **원본과 같은 폴더 구조**로 따로. 끝나면 원본 해시로 바뀌지 않았음을 확인해요.
- `find -print0 | xargs -0`, `"$변수"`로 **공백이 든 이름**을 지켜요. `$(find …)`는 조용히 파일을 빠뜨려요.
- tshark·capinfos는 **`.gz`와 pcapng를 그대로** 읽어요. 잘린 파일은 읽을 수 있는 데까지 읽고 경고를 내니, 경고를 **모아서 확인**해요.
- 결과가 있으면 건너뛰는 구조라 **다시 돌려도 안전**하고, `xargs -P`로 **병렬**로 돌릴 수 있어요. 작업 내용을 바꾸면 그 결과를 지우고 다시 돌려요.
- 패시브 DNS 줄 수는 조회 수가 아니에요. **답 레코드 수, 여러 센서·출처의 중복, DNS 서버의 상위 조회**를 가려서 세요.
- IP 하나에 이름이 여럿일 수 있고, `/24` → 할당 블록 → 조직(ASN)으로 넓힐수록 보이는 범위가 달라요. 출처와 기준 시점을 적어요.
- 모은 결과는 NXDOMAIN 몰림처럼 **파일 하나에서는 안 보이는 패턴**을 드러내요.

## 복습 문제 { #review }

**문제 1. (공백과 빠진 파일)** `cat $(find . -name '*.pdns') | wc -l`이 7,488을, `find . -name '*.pdns' -print0 | xargs -0 cat | wc -l`이 7,505를 냈어요. 무엇이 다르고, 어느 쪽이 맞나요?

??? success "정답과 해설"
    뒤쪽이 맞아요. `$(find …)`의 결과는 셸이 **공백에서 잘라** 인자로 넘기기 때문에 `laptop capture 10.10.6.27.pdns`가 세 개의 없는 파일 이름이 되어 17줄이 빠졌어요. `-print0`와 `xargs -0`는 이름을 널 문자로 구분해 공백이 있어도 한 덩어리로 넘겨요. 오류 메시지가 났지만 파이프 중간이라면 놓치기 쉬워요.

**문제 2. (다시 돌리기)** 처리 도중 전원이 나가 절반만 끝났어요. 어떻게 이어서 하나요? 그리고 `pdns` 작업에 필드를 하나 더 넣도록 스크립트를 고쳤다면 무엇을 해야 하나요?

??? success "정답과 해설"
    같은 명령을 **그대로 다시 돌리면** 돼요. 결과가 있고 원본보다 새 파일은 건너뛰고, 남은 것만 처리해요. 결과는 `.tmp`에 썼다가 끝난 뒤 이름을 바꾸므로, 쓰다 만 파일이 완료로 취급되지 않아요. 반대로 작업 내용을 바꿨다면 옛 결과가 남아 건너뛰어지니, **그 작업의 결과 파일(`*.pdns`)을 지우고** 다시 돌려야 해요. 그래야 모든 결과가 같은 방식으로 만들어져요.

**문제 3. (줄 수와 조회 수)** `git.codehub.example` 줄이 568개예요. "이 이름이 568번 조회됐다"고 쓰면 무엇이 틀리나요?

??? success "정답과 해설"
    세 가지를 가려야 해요. ① 응답마다 A 레코드가 2개라 **한 조회가 두 줄**이에요(시각·클라이언트로 묶으면 279). ② 그중 48번은 본사 DNS 서버가 **캐시에 없어서 바깥에 다시 물은 것**(`hq-edge`)이라 PC의 조회와 같은 사건의 다음 단계예요. ③ 수동 캡처의 조회는 코어 센서에도 같은 시각으로 들어 있어 **중복**이에요(시각·클라이언트로 묶으면 합쳐져요). PC들이 한 조회는 231번이에요.

**문제 4. (주소 범위)** `198.18.79.33`과 관련된 곳을 넓혀 찾으려고 `198.18.79.0/24`로 검색했어요. 무엇을 놓칠 수 있고, 어떻게 보완하나요?

??? success "정답과 해설"
    `/24`는 관례적인 단위일 뿐이라, 같은 회사의 다른 블록(`198.18.102.7`, `198.18.64.10`)을 놓쳐요. `whois` 등으로 **실제 할당 블록**(`198.18.64.0/18`)을 찾아 넓히고, 다시 **조직(ASN) 단위**로 넓히면 주 블록 밖에 있는 이름 서버(`203.0.113.53–54`)까지 보여요. 이때 WHOIS와 ASN 데이터베이스가 다를 수 있으니 출처와 기준 시점을 함께 적어요.

**문제 5. (패턴 찾기)** 이틀치 결과에서 NXDOMAIN 63건이 한 PC에 몰려 있고, 그 PC만 묻고 답을 받은 이름이 하나 있었어요. 이걸로 무엇을 말할 수 있고, 무엇은 말할 수 없나요? 다음에 볼 것은요?

??? success "정답과 해설"
    말할 수 있는 것: 2026-12-04 10시대(UTC)에 `10.20.3.17`이 사람이 읽기 어려운 이름을 수십 개 연달아 물었고, 하나(`ggesuybnxfukpd.example`)만 `192.0.2.201`로 풀렸다는 것. DGA를 쓰는 프로그램의 전형적인 모양이에요. 말할 수 없는 것: 그 주소와 **실제로 통신했는지**, 무엇을 주고받았는지는 DNS만으로는 몰라요. 다음에는 같은 시간대의 `branch-gw` 원본 pcap에서 `192.0.2.201`과의 세션, 플로 기록, 프록시·방화벽 로그, 그리고 그 PC 자체를 봐요.

## 참고 자료 { #references }

- 작업 환경에서 쓴 도구: bash 5, GNU findutils(`find`·`xargs`), mawk 1.3.4, tshark·capinfos 4.2.2, 파이썬 3.13, scapy 2.8.0. 실행 결과는 2026-12-14 새벽(KST)에 얻었습니다.
- 주소 범위: [RFC 5737](https://www.rfc-editor.org/rfc/rfc5737)(문서용 IPv4 주소), [RFC 2544](https://www.rfc-editor.org/rfc/rfc2544)의 `198.18.0.0/15`(시험용), [RFC 6996](https://www.rfc-editor.org/rfc/rfc6996)(사설용 ASN).
- 이 시리즈의 [1.14강](../part-1/working-environment-tips.md)(반복문·`xargs`·압축 파일 다루기), [2.13강](../part-2/elastic-stack-sof-elk.md)(Elastic Stack), [4.4강](lab-phishing-smtp.md)(tshark 기반 패시브 DNS), [4.8강](cli-tools.md)(명령줄 도구), [4.9강](cli-intrusion-lab.md)(명령줄 침입 분석), [4.11강](arkime-lab.md)(두 센서의 중복 다루기).

!!! note "이 페이지에 대하여"
    여러 학습 자료를 바탕으로 직접 다시 쓴 개인 학습 노트입니다. 실습 캡처와 스크립트는 이 페이지에 실린 대로 직접 만들었고, 실행 결과는 이 환경에서 직접 얻었습니다. 사례와 이름, 주소, 조직은 가상입니다.
