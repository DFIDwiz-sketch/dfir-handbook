---
title: "3.4강 — 실습 가이드: 일주일치 플로우를 Elasticsearch에 넣고 그림으로 훑어보기"
tags:
  - training
  - network-forensics
  - netflow
  - elasticsearch
  - lab
---

# 3.4강 — 실습 가이드: 일주일치 플로우를 Elasticsearch에 넣고 그림으로 훑어보기 { #lab-visual-flow-analysis }

!!! abstract "이번 회차의 범위"
    - 일주일치 연습 플로우를 만들고, nfdump로 꺼내 **Elasticsearch**&#8203;에 넣기(직접 만든 짧은 적재 스크립트)
    - [주의] 넣은 뒤에는 **원본과 개수·합계를 맞대어** 확인하기
    - [주의] ES|QL의 날짜 묶음은 기본이 UTC다. `SET time_zone`으로 사건 현장의 하루에 맞추기(직접 시험)
    - "평소의 모양"을 그림으로 먼저 익히고, 그 모양에서 벗어난 것 찾기
    - 늘 켜져 있는 대화(비컨 후보), 처음 보는 목적지, 드문 포트, 밤의 사내 이동을 질의로 골라내기
    - Kibana에서 같은 일을 할 때의 주의점, 그리고 다음 회차(3.5강)로 넘길 단서 정리

!!! note "실습 환경과 표기"
    **(직접 실행 결과)**&#8203;는 이 작업 환경(Ubuntu 24.04)에서 2026-12-09에 얻었습니다. nfdump·nfpcapd 1.7.3, 공식 Docker 이미지로 띄운 **Elasticsearch 9.4.3**(단일 노드), 파이썬 3 표준 라이브러리를 썼어요. **Kibana는 이 환경에서 띄우지 못했습니다**(이미지를 받는 요청이 거부됨). 그래서 그림은 ES|QL 결과를 matplotlib 3.11로 직접 그렸고, 10절의 Kibana 설명은 공식 문서(2026-12-09 확인)를 바탕으로 합니다. 연습 데이터는 이번 회차를 위해 새로 만든 가상 회사의 일주일이고, 사례 전체가 **(가상 사례)**&#8203;입니다.

## 0. 실습 개요 { #overview }

**목표.** 일주일치 플로우를 검색 엔진에 넣고, 숫자 표와 그림으로 훑어서 **조사할 단서 서너 개**를 뽑아냅니다. 아직 결론을 내지 않아요. 단서를 들고 3.5강에서 내부 이동을 추적합니다.

**왜 중요한가.** 3.3강의 nfdump는 질문이 분명할 때 강합니다. 하지만 "이 회사의 일주일에 뭔가 이상한 게 있나?"처럼 질문이 흐릿할 때는 그림이 빠릅니다. 사람의 눈은 표 백 줄보다 막대 백 개에서 튀는 것을 더 빨리 찾거든요. 그리고 그림으로 보려면 먼저 **평소의 모양**을 알아야 합니다. 평소를 모르면 무엇이 튀는지도 모르니까요.

**접근 방법.** 아래 순서로 갑니다.

**그림 1. 이번 실습의 흐름**

```mermaid
flowchart TD
    A["연습 pcap 만들기<br/>mk34.py"] --> B["플로우 파일<br/>nfpcapd → flows/core"]
    B --> C["nfdump로 꺼내기<br/>fmt: 출력"]
    C --> D["Elasticsearch에 넣기<br/>nf2es.py"]
    D --> E["넣은 만큼 들어왔나<br/>nfdump -I와 비교"]
    E --> F["ES|QL로 묻기<br/>하루·한 시간 단위, 늘 켜진 대화, 새 목적지"]
    F --> G["그림으로 보기<br/>평소의 모양과 튀는 곳"]
    G --> H["단서 정리<br/>3.5강으로"]
```

**무엇을 봐야 하는지:** 왼쪽 위에서 오른쪽 아래로 가는 동안 데이터의 모양이 세 번 바뀝니다(pcap → nfcapd 파일 → Elasticsearch 문서). 바뀔 때마다 **무언가 빠지거나 바뀔 수 있으니** E 단계에서 원본과 맞대어 봅니다. 그리고 G에서 그림을 보기 전에 F에서 숫자로 먼저 확인해요. 그림은 눈을 끌지만, 숫자가 그림의 근거입니다.

## 1. 준비: 일주일치 연습 데이터 만들기 { #prepare }

**(가상 사례)** 직원 20명 정도의 회사입니다. 사용자 PC는 `10.10.6.0/24`, 관리자 PC 두 대는 `10.10.5.0/24`, 서버(도메인 컨트롤러 `.10`, 파일 서버 `.20`, 사내 웹 `.40`, 데이터베이스 `.50`)는 `10.10.1.0/24`, 백업 서버는 `10.10.2.30`에 있어요. 구간 사이와 인터넷으로 가는 길은 **코어 스위치**가 라우팅하고, 그 스위치가 플로우를 내보냅니다. 사용자 구간에는 별도의 **센서**도 하나 있어요(3.5강과 3.6강에서 씁니다). 기간은 2026년 11월 9일(월) 0시부터 15일(일) 24시까지(KST)입니다.

데이터는 3.3강의 `pcapw.py`와 아래 `mk34.py`로 만듭니다.

??? note "mk34.py (일주일치 연습 pcap 생성기, 3.3강의 pcapw.py 필요)"
    ```python
    # 3.4~3.6강 연습 데이터: 2026-11-09(월) 00:00 KST부터 일주일(가상)
    # pcap 두 개를 쓴다: 코어 스위치가 라우팅하는 것(구간 사이, 인터넷으로 가는 것)과
    # 사용자 구간(10.10.6.0/24)의 센서가 보는 것
    import sys, random
    from pcapw import W
    random.seed(34)
    core_out, user_out = sys.argv[1], sys.argv[2]
    W0 = 1794150000.0                       # 2026-11-08 15:00 UTC = 2026-11-09 00:00 KST
    DAY = 86400.0
    def at(d, h, m=0, s=0.0): return W0 + d*DAY + h*3600 + m*60 + s      # d = 0(월) ~ 6(일), KST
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
        """RDP 비슷한 세션: 작은 입력과 그보다 큰 화면 갱신이 대략 1초마다"""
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
    # ---------------- 사건(가상) ----------------
    X, A2 = '10.10.6.23', '10.10.5.12'
    C2, EXF = '203.0.113.99', '198.51.100.150'
    def incident(d):
        if d >= 1:   # 화 10:14:22부터 약 60초마다 비컨
            t = at(1, 10, 14, 22.0) if d == 1 else at(d, 0, 0, random.uniform(0, 60))
            while t < at(d, 24):
                if random.random() < 0.03: tcp(t, X, C2, 443, random.randint(1500, 30000), random.randint(4000, 60000), random.uniform(0.5, 3), rtt=0.12)
                else: tcp(t, X, C2, 443, random.randint(200, 400), random.randint(150, 600), random.uniform(0.2, 0.5), rtt=0.12)
                t += random.uniform(54, 66)
        if d == 2:   # 수 21:05 X에서 정찰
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
        if d == 3:   # 목 02:03 관리자 PC로 RDP, 이어서 서버로
            t = at(3, 2, 3, 41.0); interactive(t, X, A2, 3389, 92)
            t = at(3, 2, 11, 2.0)
            for srv in (DC, FS, WEB, DB): t = tcp(t, A2, srv, 445, random.randint(4000, 9000), random.randint(8000, 40000), random.uniform(0.3, 1)) + random.uniform(5, 15)
            interactive(at(3, 2, 15, 30.0), A2, DB, 3389, 50)
            t = at(3, 2, 40, 9.0)
            for i in range(5): t = tcp(t, DB, A2, 445, random.randint(95_000_000, 105_000_000), random.randint(300_000, 600_000), random.uniform(90, 140)) + random.uniform(4, 10)
            t = at(3, 3, 20, 44.0)
            for i in range(5): t = tcp(t, X, A2, 445, random.randint(20_000, 50_000), random.randint(95_000_000, 105_000_000), random.uniform(60, 100)) + random.uniform(3, 8)
        if d == 5:   # 토 03:02 외부로 SSH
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

    스크립트에 사건이 그대로 적혀 있으니, 본문을 먼저 따라가고 나중에 열어 보길 권해요.

```bash
python3 mk34.py core.pcap user.pcap
mkdir -p flows/core flows/user
TZ=UTC nfpcapd -r core.pcap -w flows/core -S 1 -t 300 -z=lz4
TZ=UTC nfpcapd -r user.pcap -w flows/user -S 1 -t 300 -z=lz4
nfdump -R flows/core -I
```

- `mk34.py core.pcap user.pcap`: 코어 스위치가 보는 패킷과 사용자 구간 센서가 보는 패킷을 각각 씁니다. 같은 /24 안끼리의 패킷은 코어 스위치를 지나지 않으므로 `core.pcap`에서 빠져요(3.2강 2.1절).
- `nfpcapd … -S 1 -t 300`: 3.3강과 같은 방식으로 날짜 폴더에 5분 단위 파일을 만듭니다. 이번 회차는 `flows/core`만 씁니다.
- `nfdump -R flows/core -I`: 무엇이 얼마나 들어 있는지 요약합니다. 이 숫자가 4절의 기준이 돼요.

**(직접 실행 결과)** (`mk34.py`의 출력과 `-I`의 일부)

```text
6081794 4663873
Flows: 104048
Packets: 6081794
Bytes: 5880891573
First: 1794150000
Last: 1794754778
```

코어 쪽 패킷 6,081,794개가 플로우 104,048개, 약 5.9GB가 됐습니다. `First`는 KST 11월 9일 0시, `Last`는 15일 23:59:38이에요.

## 2. Elasticsearch 띄우기 { #elasticsearch }

```bash
docker run -d --name es -p 9200:9200 \
  -e discovery.type=single-node -e xpack.security.enabled=false \
  -e ES_JAVA_OPTS="-Xms2g -Xmx2g" elasticsearch:9.4.3
curl -s localhost:9200 | grep '"number"'
```

- `discovery.type=single-node`: 노드 하나로 혼자 동작하게 합니다.
- `xpack.security.enabled=false`: 로그인과 암호화를 끕니다. **혼자 쓰는 실습 컴퓨터에서만** 이렇게 하세요. 실제 증거를 다루는 환경에서는 인증과 TLS를 켜 둡니다.
- `ES_JAVA_OPTS="-Xms2g -Xmx2g"`: 메모리를 2GB로 정합니다. 이번 데이터에는 충분해요.

**(직접 실행 결과)**

```text
    "number" : "9.4.3",
```

## 3. 플로우를 문서로 넣기 { #load }

Elasticsearch에 nfcapd 파일을 직접 읽는 기능은 없습니다. 그래서 nfdump로 필요한 칸을 글자로 꺼내고, 짧은 파이썬 스크립트로 한 줄씩 문서(JSON)로 바꿔 한꺼번에(bulk) 넣습니다.

??? note "nf2es.py (nfdump 출력을 Elasticsearch에 넣는 연습용 적재 스크립트)"
    ```python
    # nfdump 기록을 Elasticsearch에 넣는다(bulk API). 사용법: python3 nf2es.py <nfcapd 폴더> <색인 이름> <관찰 지점 이름>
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
    PROTO = {'1': 'icmp', '6': 'tcp', '17': 'udp', '50': 'esp'}   # -N은 프로토콜을 번호로 찍는다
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

스크립트가 하는 일을 순서대로 보면 이렇습니다.

1. **매핑을 먼저 만듭니다.** 주소 칸은 `ip` 형식으로 정해서 `10.10.0.0/16` 같은 대역 조건을 쓸 수 있게 하고, 바이트·패킷은 숫자(`long`), 시각은 `date`로 정해요. 매핑 없이 넣으면 Elasticsearch가 형식을 추측하는데, 주소가 글자(`text`)로 잡히면 대역 검색이 안 됩니다(2.13강의 형식 문제).
2. **`TZ=UTC`로 nfdump를 실행해** 시각을 UTC로 받고, 끝에 `Z`를 붙여 "이건 UTC"라고 분명히 적습니다. 3.3강에서 봤듯이 nfdump 출력에는 시간대 표시가 없어서, 이걸 빼먹으면 9시간 어긋난 채로 들어갈 수 있어요.
3. **`-N`으로 숫자를 그대로** 받습니다(`58.2 M`이 아니라 `58170523`). 다만 `-N`을 쓰면 프로토콜도 이름이 아니라 번호(6, 17)로 나와서, 스크립트에서 `tcp`, `udp`로 바꿔 줍니다. 처음 넣었을 때 이걸 몰라서 `network.transport`에 `6`, `17`이 들어갔어요. 넣은 뒤 값을 한 번 훑어보는 습관이 이런 걸 잡아 줍니다.
4. 필드 이름은 Elastic의 공통 형식(ECS)을 따랐습니다(`source.ip`, `destination.port`, `network.bytes` 등). 2.13강의 다른 로그와 같은 이름이라 함께 보기 쉬워요.

```bash
python3 nf2es.py flows/core flows-core core
```

**(직접 실행 결과)**

```text
104048 records sent
```

## 4. 넣은 만큼 들어왔나 { #verify-load }

**목표:** 색인된 문서 수와 바이트 합계, 처음·마지막 시각이 원본(`nfdump -I`)과 같은지 확인합니다.

**왜 중요한가:** 적재 단계에서 줄이 조용히 빠지거나(형식이 안 맞는 줄), 시각이 어긋나거나(시간대), 숫자가 잘릴 수 있습니다. 이후의 모든 그림은 이 색인을 믿고 그리니까 여기서 한 번 맞춰 둬야 해요.

ES|QL은 `FROM 색인 | 명령 | 명령 …`처럼 파이프로 이어 쓰는 Elasticsearch의 질의 언어입니다(2.13강). 이 실습에서는 질의를 파일로 적어 `curl`로 보내는 작은 도우미 `q.sh`를 씁니다.

```bash
cat > q.sh <<'EOF'
#!/bin/sh
# 표준 입력으로 받은 ES|QL 질의를 실행하고 표로 출력
python3 -c 'import json,sys; print(json.dumps({"query": sys.stdin.read()}))' | curl -s -H 'Content-Type: application/json' 'localhost:9200/_query?format=txt' --data-binary @-
EOF
chmod +x q.sh
```

- `python3 -c '…'`: 질의 글자를 JSON으로 안전하게 감쌉니다(따옴표와 줄바꿈 처리).
- `_query?format=txt`: ES|QL 결과를 사람이 읽기 좋은 표로 받습니다.

```bash
./q.sh <<'EOF'
FROM flows-core
| STATS records = COUNT(*), bytes = SUM(network.bytes), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp)
EOF
```

- `STATS … = 함수(…)`: 전체에 대해 개수, 합계, 최솟값, 최댓값을 구합니다.
- 이름을 `first`, `last`로 붙이면 문법 오류가 납니다. ES|QL에서 `first`/`last`는 정렬 옵션(`NULLS FIRST`)에 쓰는 예약어라서 `first_seen`처럼 바꿨어요(직접 겪은 오류).

**(직접 실행 결과)**

```text
    records    |     bytes     |       first_seen       |       last_seen
---------------+---------------+------------------------+------------------------
104048         |5880891573     |2026-11-08T15:00:00.000Z|2026-11-15T14:59:37.632Z
```

**해석:** 문서 104,048개, 바이트 5,880,891,573으로 `nfdump -I`와 **정확히 같습니다.** 처음 시각 `2026-11-08T15:00:00Z`는 KST 11월 9일 0시이고, 마지막 시각은 마지막 플로우의 **시작** 시각이라 `-I`의 `Last`(마지막 플로우의 끝)보다 조금 이릅니다. 이 차이는 무엇을 셌는지의 차이이니 문제가 아니에요.

## 5. 하루 단위로 보기: 누구의 하루인가 { #daily }

**목표:** 날마다, 방향별(들어옴·나감·사내끼리)로 얼마가 오갔는지 봅니다.

**왜 중요한가:** 일주일을 일곱 줄로 줄이면 "평소의 하루"와 "다른 하루"가 바로 보입니다. 그런데 "하루"의 경계를 어디에 긋느냐에 따라 사건이 **다른 날로** 옮겨 갈 수 있어요.

먼저 시간대를 정하지 않고 사내끼리 오간 양을 하루 단위로 묶어 봅니다.

```bash
./q.sh <<'EOF'
FROM flows-core
| WHERE CIDR_MATCH(source.ip, "10.10.0.0/16") AND CIDR_MATCH(destination.ip, "10.10.0.0/16")
| STATS MB = ROUND(SUM(network.bytes) / 1000000.0, 1) BY day = DATE_TRUNC(1 day, @timestamp)
| SORT day
EOF
```

- `CIDR_MATCH(주소, "대역")`: 주소가 그 대역 안이면 참. 3절에서 주소를 `ip` 형식으로 넣었기 때문에 쓸 수 있어요.
- `DATE_TRUNC(1 day, @timestamp)`: 시각을 그날 0시로 내립니다. `BY day = …`로 그 값별로 묶어요.
- `ROUND(SUM(…) / 1000000.0, 1)`: 바이트를 MB(백만 바이트)로 바꿔 소수 첫째 자리까지.

**(직접 실행 결과)**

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

11월 11일(수)이 튀어 보이고, 데이터에 없어야 할 11월 8일(일)이 있습니다. 왜일까요? ES|QL은 날짜 함수를 **기본적으로 UTC로** 계산하기 때문이에요. KST 하루는 UTC로 전날 15시부터 시작하니, KST 9일 0~9시가 UTC 8일로 들어갔고, KST 목요일 새벽의 일이 UTC 수요일에 묶였습니다. 사건 현장의 사람들에게 "수요일에 이상했다"고 말하면 엉뚱한 날을 뒤지게 되죠.

ES|QL에서는 질의 앞에 `SET time_zone`을 붙여 날짜 함수의 시간대를 바꿀 수 있습니다(같은 일을 하는 `time_zone` 요청 인자도 있어요). 방향 구분까지 넣어 다시 묶어 봅니다.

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

- `SET time_zone = "Asia/Seoul";`: 이 질의의 날짜 계산(`DATE_TRUNC`, `DATE_FORMAT`, `DATE_EXTRACT`)을 서울 시간대로 합니다.
- `EVAL dir = CASE(조건, 값, 조건, 값, 나머지)`: 새 칸 `dir`을 만듭니다. 출발지가 사내이고 목적지가 밖이면 `out`, 반대면 `in`, 나머지는 `internal`.
- `DATE_FORMAT("yyyy-MM-dd EEE", day)`: 날짜를 요일까지 붙인 글자로 바꿉니다.

**(직접 실행 결과)**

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

**해석:** 평일의 모양은 비슷합니다. 들어옴 약 450MB(업무 중 내려받기), 사내끼리 약 310MB, 나감 약 15MB. 주말은 사람이 없어 들어옴이 크게 줄어요. 여기서 벗어난 날이 둘 있습니다. **목요일의 사내끼리 1,375.8MB**(평소의 4배 이상)와 **토요일의 나감 531.6MB**(평일의 30배 이상, 그것도 사람이 거의 없는 주말에). 그리고 시간대를 맞추니 튀는 날이 수요일에서 목요일로 옮겨 갔습니다.

## 6. 한 시간 단위의 그림: 평소의 모양 { #hourly }

**목표:** 같은 데이터를 한 시간 단위로 그려서 하루 안의 리듬과 튀는 시각을 봅니다.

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

- `DATE_TRUNC(1 hour, …)`: 한 시간 단위로 내립니다. 일주일이면 방향마다 168칸이에요.
- `LIMIT 1000`: ES|QL은 따로 정하지 않으면 결과를 1,000줄로 자르므로(기본값), 줄 수가 많을 때는 직접 정해 줍니다. 이 질의는 최대 504줄이라 1,000이면 충분해요.

이 결과를 방향별로 세 칸에 나눠 그린 것이 그림 2입니다.

**그림 2. 시간별 전송량(MB), 코어 스위치 플로우, KST**

![시간별 전송량을 들어옴, 나감, 사내끼리 세 칸으로 그린 막대그래프. 평일 낮의 들어옴, 매일 01시의 사내 백업, 목요일 02~03시의 사내 전송, 토요일 03시의 나감이 보인다](../../../assets/network-forensics/flows-hourly-volume.png){ loading=lazy }

**무엇을 봐야 하는지:** 세 칸은 **세로축 눈금이 서로 다릅니다**(들어옴은 60MB, 나머지는 600MB까지). 양을 칸끼리 비교하지 말고 각 칸 안의 모양을 보세요.

- **들어옴**(맨 위): 평일 9시~18시에 막대가 서고 점심 무렵 한 칸이 낮아집니다. 새벽 3시쯤의 작은 막대는 켜 둔 PC들의 업데이트예요. 주말은 거의 비어 있습니다. 이게 이 회사의 **평소 리듬**입니다.
- **사내끼리**(맨 아래): 매일 01시에 150MB 안팎의 막대가 하나씩 섭니다. 일곱 밤 모두 같은 시각이라 정해진 작업(백업)처럼 보여요. 평일 낮에는 파일 서버 사용으로 낮은 막대가 이어지고요. 그런데 **목요일 02시와 03시**에는 백업보다 세 배 넘게 큰 막대가 두 개 있습니다. 평소의 리듬에 없는 모양이에요.
- **나감**(가운데): 평일에는 막대가 바닥에 붙을 만큼 작습니다. **토요일 03시** 한 칸만 500MB 넘게 솟아 있어요.

**[주의] 로그 눈금.** 양이 몇 자리씩 차이 나면 세로축을 로그 눈금(1, 10, 100, 1000…)으로 그리기도 해요. 작은 막대가 보이게 되는 대신, **열 배 차이가 한 칸 차이**로 보여서 큰 사건이 평범해 보이고 작은 흔들림이 커 보입니다. 남이 만든 대시보드를 볼 때는 축이 로그인지 먼저 확인하고, 보고서에 그림을 넣을 때는 축 눈금을 적어 두세요.

그림은 "어디를 볼지"를 알려 줄 뿐입니다. 01시 막대를 "백업"이라고 부른 것도 아직 **가설**이에요. 8절에서 질의로 누가 누구에게 보냈는지 확인합니다.

## 7. 늘 켜져 있는 대화 찾기 { #always-on }

**목표:** 사내에서 밖으로 나가는 대화 중 **거의 모든 시간대에** 나타나는 것을 찾습니다.

**왜 중요한가:** 사람이 하는 일에는 리듬이 있습니다(출근, 점심, 퇴근, 주말). 반대로 프로그램이 정해진 간격으로 밖에 연락하는 **비컨(beacon)**&#8203;은 밤낮없이 일정하게 나타나요. 물론 업데이트 확인, 시간 동기화, DNS 전달 같은 정상 프로그램도 그렇게 동작하니, "늘 켜져 있다"는 건 단서일 뿐 증거가 아닙니다. 비컨 탐지 전반은 [비코닝과 C2 탐지](../../../network/beaconing-c2.md) 문서에 따로 정리해 두었어요.

```bash
./q.sh <<'EOF'
FROM flows-core
| WHERE CIDR_MATCH(source.ip, "10.10.0.0/16") AND NOT CIDR_MATCH(destination.ip, "10.10.0.0/16")
| EVAL hour = DATE_TRUNC(1 hour, @timestamp)
| STATS records = COUNT(*), hours = COUNT_DISTINCT(hour), avg_bytes = ROUND(AVG(network.bytes)) BY source.ip, destination.ip
| SORT hours DESC, records DESC | LIMIT 8
EOF
```

- `COUNT_DISTINCT(hour)`: 그 대화가 **몇 개의 서로 다른 시간대**에 나타났는지 셉니다. 일주일은 168시간이에요.
- 이 질의는 시간대가 상관없습니다. 몇 시간에 걸쳐 나타났는지만 세니까요.

**(직접 실행 결과)**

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

168시간 모두에 나타난 두 줄은 도메인 컨트롤러(`10.10.1.10`)가 외부 DNS 서버로 질의를 넘기는 것과 시간 서버(`.123`, 시간 동기화)입니다. 서버라면 자연스러운 모습이에요. 4번째 줄부터는 사용자 PC가 업무 시간에 쓰는 서비스로 32~38시간(평일 낮)에 나타납니다. 그 사이에 **사용자 PC `10.10.6.23`이 `203.0.113.99`와 134시간**에 걸쳐 8,029번 대화했어요. 사람이 쓰는 PC가 밤과 주말에도 한 시간도 빠짐없이 밖에 연락했다는 뜻입니다. 134시간은 화요일 10시부터 일요일 끝까지의 시간 수와 같아요.

한 시간에 몇 번씩인지 그려 보면 모양이 더 분명합니다.

**그림 3. 시간별 기록 수(출발지 → 목적지 방향), KST**

![세 대화의 시간별 기록 수 막대그래프. DNS 전달은 업무 시간에 많고 밤에 적다. 일반 PC는 평일 낮에만 있다. 10.10.6.23에서 203.0.113.99로는 화요일 10시부터 밤낮없이 시간당 약 60회로 평평하다](../../../assets/network-forensics/flows-hourly-records.png){ loading=lazy }

**무엇을 봐야 하는지:** 세 칸의 세로축 눈금은 같습니다. 맨 위의 DNS 전달은 늘 있지만 **사람의 리듬을 따라** 낮에 많고 밤에 적어요. 사람들이 낮에 웹을 쓰니까요. 가운데 일반 PC는 평일 낮에만 있습니다. 맨 아래 `10.10.6.23 → 203.0.113.99`는 화요일 10시부터 **밤낮도 요일도 없이 시간당 약 60회로 평평합니다.** "늘 있다"는 점은 DNS 전달과 같지만, 사람의 리듬이 전혀 없다는 점이 다릅니다.

간격도 직접 재 봤습니다. nfdump로 그 대화의 시작 시각만 뽑아, 이웃한 두 기록 사이의 간격을 요약하는 짧은 스크립트에 넘겼어요.

??? note "intervals.py (시작 시각 사이의 간격 요약)"
    ```python
    # 한 줄에 하나씩 들어오는 시작 시각(nfdump fmt:%ts)을 읽어, 이웃한 시각 사이의 간격을 요약한다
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

- `-o "fmt:%ts"`: 시작 시각만 한 줄에 하나씩 찍습니다. `-O tstart`로 시간순 정렬이 돼 있어야 간격이 맞아요.
- `stdev`(표준편차): 간격이 평균에서 얼마나 흩어지는지. 작을수록 규칙적입니다.

**(직접 실행 결과)**

```text
records 8029, gaps 8028
min 46.6s  median 60.0s  max 79.6s  mean 60.0s  stdev 3.5s
gaps between 54 and 66 s: 8026 (100.0%)

records 5175, gaps 5174
min 0.0s  median 38.3s  max 2504.7s  mean 116.7s  stdev 234.8s
gaps between 54 and 66 s: 309 (6.0%)
```

**해석:** ① 관찰한 사실: `10.10.6.23`은 화요일 10:14부터 일요일 끝까지 `203.0.113.99:443`에 평균 60.0초, 표준편차 3.5초 간격으로 8,029번 연결했고, 간격의 거의 전부가 54~66초 안에 있다. 한 번에 오간 양은 평균 약 1KB로 작다. 비교한 DNS 전달은 간격이 0초부터 40분 넘게까지 흩어진다(표준편차 234.8초). ② 가설: 60초 ± 10% 정도의 흔들림(jitter)을 둔 비컨일 수 있다. 정상 프로그램(메신저, 원격 관리 도구, 보안 제품의 상태 보고)일 가능성도 있다. ③ 추가 증거가 필요한 결론: 그 PC에서 어떤 프로세스가 그 연결을 맺었는지(단말 기록), `203.0.113.99`가 어떤 이름으로 조회됐는지(DNS 기록, 이번엔 PC가 DNS를 거치지 않았을 수도 있음), 그 주소의 소유자와 평판(1.14강의 GeoIP, 위협 정보), TLS의 SNI나 인증서(1.12강)가 필요합니다. 그리고 **언제 시작됐는지**(화요일 10:14)가 다음 단서예요. 그 시각 직전에 그 PC에서 무슨 일이 있었는지 봐야 합니다.

## 8. 처음 보는 목적지, 드문 포트, 밤의 사내 이동 { #new-and-rare }

**목표:** 세 가지 질문으로 단서를 더 모읍니다. 이번 주 중간에 **처음 나타난** 외부 목적지는? 밖으로 나가는 **포트** 중 드문 것은? **밤에** 사내끼리 무엇이 움직였나?

**처음 보는 목적지.** 월요일 오후(KST 15시, UTC 06시) 이후에 처음 나타난 외부 목적지를 봅니다. 월요일 오전에 평소의 서비스들이 모두 한 번씩은 나타나니, 그 뒤에 처음 보이는 것은 "평소에 없던 것"일 가능성이 커요.

```bash
./q.sh <<'EOF'
FROM flows-core
| WHERE CIDR_MATCH(source.ip, "10.10.0.0/16") AND NOT CIDR_MATCH(destination.ip, "10.10.0.0/16")
| STATS first_seen = MIN(@timestamp), records = COUNT(*), MB = ROUND(SUM(network.bytes) / 1000000.0, 1) BY destination.ip
| WHERE first_seen > "2026-11-09T06:00:00Z"
| SORT first_seen
EOF
```

- `STATS first_seen = MIN(@timestamp) BY destination.ip`: 목적지마다 처음 나타난 시각을 구합니다.
- 두 번째 `WHERE`: 묶은 **결과**에 거는 조건입니다. ES|QL은 명령을 위에서 아래로 차례로 적용해서, `STATS` 앞의 `WHERE`는 기록을, `STATS` 뒤의 `WHERE`는 집계 결과를 거릅니다. 같은 `WHERE`라도 자리에 따라 뜻이 달라져요.

**(직접 실행 결과)**

```text
       first_seen       |    records    |      MB       |destination.ip
------------------------+---------------+---------------+---------------
2026-11-10T01:14:22.000Z|8029           |8.1            |203.0.113.99
2026-11-13T18:02:17.000Z|10             |529.5          |198.51.100.150
```

두 개뿐입니다. 하나는 7절의 `203.0.113.99`(UTC 화 01:14 = KST 화 10:14)이고, 다른 하나는 **`198.51.100.150`, 처음 나타난 시각이 KST 토요일 03:02**이며 기록 10개에 529.5MB예요. 그림 2의 토요일 03시 막대와 시각과 양이 맞습니다.

**드문 포트.** 밖으로 나간 기록을 목적지 포트별로 묶습니다.

```bash
./q.sh <<'EOF'
FROM flows-core
| WHERE CIDR_MATCH(source.ip, "10.10.0.0/16") AND NOT CIDR_MATCH(destination.ip, "10.10.0.0/16")
| STATS records = COUNT(*), sources = COUNT_DISTINCT(source.ip), MB = ROUND(SUM(network.bytes) / 1000000.0, 1) BY network.transport, destination.port
| SORT MB DESC
EOF
```

**(직접 실행 결과)**

```text
    records    |    sources    |      MB       |network.transport|destination.port
---------------+---------------+---------------+-----------------+----------------
10             |1              |529.5          |tcp              |22
24077          |22             |80.0           |tcp              |443
5175           |1              |0.3            |udp              |53
168            |1              |0.0            |udp              |123
```

이 회사에서 밖으로 나가는 TCP는 평소 443뿐인데, **22번(SSH) 기록 10개가 단 한 곳의 출발지에서** 나갔고 그 양이 일주일 동안 밖으로 나간 전체의 대부분입니다. 이 질의에서 `sources` 칸이 "몇 대가 썼나"를 알려 주는 게 중요해요. 22대가 쓰는 443과 1대만 쓰는 22는 무게가 다르니까요. 출발지가 어디인지는 같은 조건에 `BY source.ip`를 더하면 됩니다(`10.10.6.23`이에요).

**밤의 사내 이동.** KST 0시~6시에 사내끼리 오간 것을 출발지·목적지로 묶습니다.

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

- `DATE_EXTRACT("hour_of_day", @timestamp) < 6`: 시각의 "시"만 꺼내 0~5시를 고릅니다. `SET time_zone` 덕분에 KST 기준이에요.
- `nights = COUNT_DISTINCT(DATE_TRUNC(1 day, …))`: 몇 밤에 걸쳐 나타났는지 셉니다. 매일 밤 도는 작업과 한 번만 있었던 일을 가르는 칸이에요.

**(직접 실행 결과)**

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

첫 줄과 넷째 줄은 파일 서버와 백업 서버 사이로 **일곱 밤 모두** 있었으니, 6절에서 "백업"이라고 부른 가설과 맞습니다(최종 확인은 백업 소프트웨어의 기록으로 해요). 나머지 네 줄은 **단 하루 밤**에만 있었고, 세 주소가 엮여 있어요. 데이터베이스 서버 `10.10.1.50`에서 관리자 PC `10.10.5.12`로 516.1MB, 관리자 PC에서 사용자 PC `10.10.6.23`으로 526.5MB, 그리고 두 쌍 사이의 작은 반대 방향 기록들. 그 사용자 PC는 7절의 비컨 후보이자 토요일의 SSH 출발지와 **같은 주소**입니다.

## 9. 더 물어볼 것: 플래그, 오래 이어진 대화, 한 주소의 양쪽 방향 { #more-questions }

**목표:** 8절까지는 "언제, 어디로, 얼마나"를 물었어요. 여기서는 플로우에 남은 다른 칸으로 세 가지를 더 묻습니다. **연결이 제대로 맺어졌나**(TCP 플래그), **얼마나 오래 이어졌나**(시작과 끝 시각), 그리고 한 주소를 **양쪽 방향으로** 모아 보면 무엇이 보이나.

**TCP 플래그로 거르기.** 3.3강 6.1절에서 봤듯이 SYN만 있고 응답이 없는 기록은 연결 시도가 실패한 흔적이고(포트 훑기, 꺼진 서버), RST가 섞인 기록은 거절이나 강제 종료의 흔적이에요. `nf2es.py`는 nfdump의 플래그 글자(`...AP.SF` 같은 8자리)를 그대로 `tcp.flags`에 넣었으니, 글자로 비교합니다.

```bash
./q.sh <<'EOF'
FROM flows-core
| WHERE network.transport == "tcp"
| EVAL syn_only = tcp.flags == "......S.", has_rst = tcp.flags LIKE "*R*"
| STATS records = COUNT(*), syn_only = COUNT(CASE(syn_only, 1, null)), with_rst = COUNT(CASE(has_rst, 1, null))
EOF
```

- `tcp.flags == "......S."`: SYN 하나**만** 켜진 기록이에요. nfdump의 `flags 0x02`와 같은 뜻입니다. `LIKE "*S*"`처럼 쓰면 S가 **들어 있는** 모든 기록이 걸리니 주의하세요(3.3강 6.1절과 같은 함정).
- `COUNT(CASE(조건, 1, null))`: 조건이 맞는 줄만 셉니다. `COUNT`는 null을 세지 않거든요.

**(직접 실행 결과)**

```text
    records    |   syn_only    |   with_rst    
---------------+---------------+---------------
61266          |0              |0              
```

이번 주 코어 스위치의 TCP 기록 61,266개에는 SYN만 있는 기록도, RST가 섞인 기록도 **하나도 없어요**. nfdump로 `flags 0x02`와 `flags R`을 걸어도 0개였습니다. 연습 데이터를 만든 `mk34.py`가 구간 사이의 연결은 모두 정상적으로 맺고 끝내도록 짰기 때문이에요. 실제 회사에서는 꺼진 PC로 가는 연결, 방화벽이 끊은 연결 때문에 이 숫자가 0일 리가 없으니, **평소의 비율**을 먼저 알아 두고 그보다 튀는 출발지를 찾습니다. 같은 데이터라도 사용자 구간 센서(`flows/user`)에는 SYN만 있는 기록 253개가 13초 안에 몰려 있는 밤이 있어요. 3.5강 9.1절에서 바로 이 조건으로 찾습니다. 코어 스위치만 봤다면 이 숫자는 0이었을 거예요.

**오래 이어진 대화.** 시작과 끝 시각의 차이(`DATE_DIFF`)로 기록 하나의 길이를 구합니다.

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

- `DATE_DIFF("seconds", @timestamp, event.end)`: 기록 하나가 이어진 초예요.
- `longest >= 290`: 가장 긴 기록이 5분 가까이 되는 쌍만 남깁니다. 왜 하필 5분인지는 아래에서 봐요.
- `busy_min = SUM(secs)`: 그 쌍의 기록 길이를 모두 더한 값, 즉 실제로 대화가 오간 시간이에요. 처음과 끝 사이의 간격(`first_seen`~`last_seen`)은 며칠에 걸친 여러 번의 접속까지 포함하니 길이의 척도로는 맞지 않아요.
- `destination.port < 10000`: 서버 쪽 포트로 간 기록만 봅니다. 이 데이터의 플로우는 **한 방향씩** 기록되어서, 같은 대화의 반대 방향 기록(출발지 포트가 3389이고 목적지가 높은 번호인 기록)이 따로 있기 때문이에요.

**(직접 실행 결과)**

```text
    records    |    longest    |   busy_min    |       first_seen       |       last_seen        |   source.ip   |destination.ip |destination.port
---------------+---------------+---------------+------------------------+------------------------+---------------+---------------+----------------
19             |312            |91.3           |2026-11-11T17:03:41.000Z|2026-11-11T18:35:41.003Z|10.10.6.23     |10.10.5.12     |3389            
18             |312            |80.5           |2026-11-09T05:52:05.000Z|2026-11-13T05:23:05.003Z|10.10.5.12     |10.10.1.50     |3389            
15             |309            |66.7           |2026-11-09T01:29:05.000Z|2026-11-13T00:27:05.003Z|10.10.5.11     |10.10.1.40     |3389            
13             |311            |55.7           |2026-11-09T01:30:05.000Z|2026-11-13T08:08:05.003Z|10.10.5.11     |10.10.1.20     |3389            
11             |310            |49.8           |2026-11-09T06:39:05.000Z|2026-11-12T01:49:05.003Z|10.10.5.12     |10.10.1.20     |3389            
```

**무엇을 봐야 하는지:** `longest`가 모두 **310초 안팎에서 멈춰요**. 원격 데스크톱 세션은 몇십 분씩 이어졌는데도요. 이건 3.1강에서 본 **활성 시간 제한**(active timeout) 때문이에요. 이번에 쓴 `nfpcapd`는 기본으로 300초가 지나면 이어지는 연결이라도 기록을 끊고 새 기록을 시작합니다(기록이 닫힐 때까지 몇 초가 더 붙어 310초 안팎이 돼요). 그래서 **"기록 하나가 몇 분짜리냐"로는 긴 연결을 찾을 수 없고**, 같은 쌍의 기록 수와 그 길이의 합으로 봐야 해요. 장비마다 이 값이 다르니(1분, 30분 등) 수집 장비의 설정을 먼저 확인하세요.

맨 위 줄이 단서예요. 사용자 PC `10.10.6.23`이 관리자 PC `10.10.5.12`의 3389(RDP)에 UTC 11일 17:03, 즉 **KST 목요일 02:03부터 03:35까지 92분** 동안 한 번에 이어서 붙어 있었습니다. 기록 19개가 하나의 긴 세션이에요. 나머지 줄은 관리자 PC들이 서버에 RDP로 들어간 것으로, 며칠에 걸쳐 여러 번 짧게 나뉘어 있는 평소의 관리 작업 모양입니다. 사용자 PC에서 관리자 PC로 가는 RDP는 방향부터 평소와 달라요. 이 세션은 3.5강에서 자세히 따라갑니다.

**한 주소를 양쪽 방향으로 모으기.** 8절의 질의는 모두 `source.ip`(보낸 쪽) 기준이었어요. 그런데 한 컴퓨터가 **받은** 것은 그 컴퓨터가 `destination.ip`인 기록에 있습니다. 한쪽 칸만 걸면 대화의 절반을 놓쳐요. 비컨 후보 `10.10.6.23`을 양쪽 칸에서 찾아 상대별로 모읍니다.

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

- `WHERE source.ip == … OR destination.ip == …`: 그 주소가 어느 쪽에 있든 다 가져옵니다. nfdump의 `host 10.10.6.23`과 같은 뜻이에요.
- `peer`, `sent`, `recv`: 방향에 따라 상대 주소와 보낸·받은 바이트를 나눠 담습니다. `0::long`은 숫자 0을 `network.bytes`와 같은 `long` 형식으로 맞춰 주는 표기예요. 그냥 `0`으로 쓰면 형식이 다르다는 오류가 납니다(직접 겪은 오류).
- `KB_per_record`: 기록 하나에 평균 몇 KB가 실렸나예요.

**(직접 실행 결과)**

```text
    records    |    packets    |    sent_MB    |    recv_MB    |     peer      | KB_per_record 
---------------+---------------+---------------+---------------+---------------+---------------
20             |532555         |529.5          |10.1           |198.51.100.150 |26980.0        
48             |531276         |7.7            |526.5          |10.10.5.12     |11129.2        
358            |32479          |3.3            |28.4           |10.10.1.20     |88.5           
16058          |83227          |8.1            |11.5           |203.0.113.99   |1.2            
72             |6292           |0.2            |6.0            |198.51.100.16  |86.1           
```

**무엇을 봐야 하는지:** 이 표에는 **세 가지 숫자**가 함께 있어요. 기록 수(연결이 몇 번이었나), 패킷 수, 바이트(얼마나 실렸나). 셋 중 하나만 보면 놓치는 게 생겨요.

- `198.51.100.150`: 기록 20개(연결 10번, 방향마다 하나씩)뿐인데 **보낸** 양이 529.5MB예요. 기록당 약 27MB. 기록 수로 정렬했다면 30개 상대 중 맨 아래쪽에 묻혔을 거예요.
- `10.10.5.12`: 반대로 **받은** 양이 526.5MB예요. 같은 PC가 사내에서 0.5GB를 받고, 밖으로 0.5GB를 보냈습니다.
- `203.0.113.99`: 기록이 16,058개로 압도적으로 많지만 기록당 1.2KB예요. 바이트로만 정렬했다면 넷째 줄로 밀려 평범해 보였을 거예요. 7절의 비컨은 "횟수"에서 튀고, 반출은 "양"에서 튑니다.

그래서 한 주소를 볼 때는 **양쪽 방향**을, 그리고 **기록 수·패킷·바이트를 함께** 봅니다. 기록 수가 8절의 표(10개)보다 두 배인 것도 양쪽 방향을 모두 모았기 때문이에요.

**주소에 소유자 붙이기(ASN·GeoIP).** 외부 주소 목록을 받으면 "이 주소는 누구 것이고 어느 나라인가"가 다음 질문이에요. 방법은 두 가지예요. 하나는 넣기 전에 붙이는 것으로, `nf2es.py`에서 [1.14강](../part-1/working-environment-tips.md)의 GeoIP 데이터베이스(mmdb)를 읽어 `destination.as.number`, `destination.as.organization.name`, `destination.geo.country_iso_code` 같은 칸을 함께 넣어요. 다른 하나는 Elasticsearch의 수집 파이프라인(ingest pipeline)에 `ip_location`(또는 `geoip`) 프로세서를 걸어 넣는 순간 붙이는 거예요. 어느 쪽이든 **조회한 데이터베이스의 날짜**를 함께 남겨 두세요. 주소의 주인과 위치는 바뀌니까요. 이번 연습 데이터의 외부 주소는 문서용으로 예약된 대역(`198.51.100.0/24`, `203.0.113.0/24`)이라 어떤 데이터베이스에도 결과가 없어서 실행 결과는 싣지 않았어요. 실제 데이터에서는 "평소 목적지는 모두 몇 개의 큰 클라우드 사업자 소속인데 이 주소 하나만 작은 호스팅 업체"처럼, 소유자 단위로 묶어 보는 것만으로 튀는 것이 드러나는 경우가 많아요.

## 10. Kibana에서 같은 일을 하려면 { #kibana }

이 환경에서는 Kibana를 띄우지 못했지만, 같은 색인과 같은 질의를 Kibana에서도 쓸 수 있습니다. 공식 문서(2026-12-09 확인)를 바탕으로 주의할 점만 정리할게요. 화면 기본 사용법은 2.13강을 보세요.

- **Discover에서 ES|QL로 질의할 수 있습니다.** 이 회차의 질의를 붙여 넣으면 되는데, Kibana 안에서는 `SET time_zone`을 **쓰지 말라**고 안내합니다. Kibana는 ES|QL의 날짜 계산에 **고급 설정의 `dateFormat:tz`**(기본값 `Browser`, 즉 보는 사람 컴퓨터의 시간대)를 자동으로 쓰고, 화면의 시각도 그 설정으로 보여 주기 때문이에요. 조사팀이 여러 나라에 있다면 브라우저마다 "하루"가 달라질 수 있으니, `dateFormat:tz`를 사건 현장 시간대나 UTC로 정하고 보고서에 적어 두세요.
- **시간 선택기가 걸립니다.** 색인에 `@timestamp` 칸이 있으면 Kibana의 시간 필터가 함께 적용돼요. 기본 범위(최근 15분)로는 이번 데이터가 하나도 안 보이니(2.13강), 범위를 2026년 11월 9일~16일로 넓혀야 합니다.
- **그림은 Lens로.** ES|QL 결과로 바로 막대그래프를 만들 수 있고(Lens visualizations using ES|QL), 그림 2처럼 `BY` 칸을 나눠 그릴 수 있어요. 세로축 눈금이 칸마다 같은지 다른지는 꼭 확인하세요. 같은 눈금이면 작은 칸의 모양이 바닥에 깔려 안 보이고, 다른 눈금이면 칸끼리 양을 비교하면 안 됩니다.
- **SOF-ELK를 쓴다면** nfcapd 파일을 `nfdump2sof-elk.sh`로 바꿔 `nfarch/` 입력 폴더에 넣으면 미리 만든 NetFlow 대시보드에서 볼 수 있습니다(2.13강). 다만 필드 이름과 시간대 처리는 그 배포판의 설정을 따르니, 4절처럼 원본과 개수부터 맞대어 보세요.

## 11. 실습 결과 정리: 3.5강으로 넘길 단서 { #leads }

| 단서 | 근거(이번 회차) | 아직 모르는 것 |
| --- | --- | --- |
| `10.10.6.23` → `203.0.113.99:443`, 화 10:14부터 60초 간격 | 7절 질의, 그림 3, 간격 요약 | 어떤 프로그램인지, 시작 직전에 무슨 일이 있었는지 |
| 목 02~03시 `10.10.1.50` → `10.10.5.12` → `10.10.6.23`로 약 0.5GB씩 | 5절 일별 표, 그림 2, 8절 밤 질의 | 누가 어떤 계정으로, 어떤 데이터를 옮겼는지. 관리자 PC가 왜 끼어 있는지 |
| 토 03:02 `10.10.6.23` → `198.51.100.150:22`, 529.5MB | 5절, 그림 2, 8절 새 목적지·포트 질의 | 보낸 것이 목요일에 옮겨진 데이터인지, 그 주소가 누구인지 |
| 매일 01시 `10.10.1.20` → `10.10.2.30` 약 150MB | 8절 밤 질의(일곱 밤) | 백업 작업 기록으로 확인 |

**해석:** ① 관찰한 사실: 하나의 사용자 PC(`10.10.6.23`)가 세 단서에 모두 등장한다. 화요일부터 규칙적으로 외부와 연락했고, 목요일 새벽에 관리자 PC를 거쳐 데이터베이스 서버 쪽에서 온 약 0.5GB를 받았으며, 토요일 새벽에 처음 보는 외부 주소로 SSH를 통해 약 0.5GB를 보냈다. ② 가설: 화요일에 감염된 PC가 원격 조종되면서 관리자 PC를 발판으로 데이터베이스의 데이터를 모아 주말 새벽에 빼냈다는 하나의 이야기로 이어질 수 있다. ③ 추가 증거가 필요한 결론: 이 이야기는 **시각과 양이 맞아떨어진다는 정황**일 뿐입니다. 목요일 새벽에 그 PC와 관리자 PC 사이, 관리자 PC와 서버 사이에 **어떤 연결이 어떤 순서로** 있었는지(3.5강), 사용자 구간 안에서는 무슨 일이 있었는지(코어 스위치에는 안 보임, 3.5강과 3.6강), 그리고 단말·서버의 인증 기록과 프로세스 기록이 필요해요.

## 12. 2026년 기준 보충 { #updates-2026 }

- **[보충] ES|QL의 시간대 설정** (확인: 2026-12-09). ES|QL의 날짜 함수는 기본이 UTC이고, 질의 앞의 `SET time_zone = "…";`이나 요청의 `time_zone` 인자로 바꿀 수 있습니다(`SET`이 요청 인자보다 우선). 9.4.3에서 두 방법 모두 결과에 `+09:00`이 붙어 나왔어요(직접 실행). Kibana 안에서는 `SET` 대신 `dateFormat:tz`를 따르도록 안내합니다. [ES|QL SET directive](https://www.elastic.co/docs/reference/query-languages/esql/directives/set), [Use ES|QL in Kibana](https://www.elastic.co/docs/explore-analyze/query-filter/languages/esql-kibana).
- **[주의] `COUNT_DISTINCT`는 근삿값일 수 있다** (확인: 2026-12-09). `COUNT_DISTINCT`는 HyperLogLog++라는 근사 알고리즘을 씁니다. 서로 다른 값이 정밀도 기준(기본 3,000, 최대 40,000)보다 적으면 거의 정확하다고 설명하지만 보장하지는 않아요. 이번 실습의 시간 수(최대 168)는 기준보다 훨씬 작지만, 대규모 데이터에서 "서로 다른 목적지 수" 같은 값을 증거로 쓸 때는 다른 방법(nfdump와 `sort -u`, 3.3강)으로 한 번 더 세어 보세요. [ES|QL COUNT_DISTINCT](https://www.elastic.co/docs/reference/query-languages/esql/functions-operators/aggregation-functions/count_distinct).
- **[보충] 실시간으로 받는다면 Elastic의 NetFlow 통합** (확인: 2026-12-09). Elastic Agent의 NetFlow Records 통합(패키지 2.25.1)은 NetFlow v1·v5·v6·v7·v8·v9와 IPFIX를 UDP(기본 2055)로 직접 받아 ECS 필드로 넣습니다. 이번 실습처럼 **보관된 nfcapd 파일**을 조사할 때는 nfdump로 꺼내 넣는 방식이 여전히 필요해요. [NetFlow Records Integration](https://www.elastic.co/docs/reference/integrations/netflow).

## 13. 정리 { #summary }

- 그림으로 훑기 전에 **넣은 만큼 들어왔는지**(개수, 합계, 처음·끝 시각)를 원본과 맞대어 봅니다.
- 주소는 `ip` 형식으로 매핑해야 대역 조건(`CIDR_MATCH`)을 쓸 수 있고, nfdump `-N`의 프로토콜 번호 같은 변환 실수는 넣은 뒤 값을 훑어보며 잡습니다.
- ES|QL의 날짜 묶음은 기본이 UTC입니다. `SET time_zone`(Kibana에서는 `dateFormat:tz`)으로 "누구의 하루인지"를 정하지 않으면 사건이 다른 날로 옮겨 갑니다.
- 먼저 평소의 모양(업무 시간의 리듬, 매일 밤의 백업)을 익히고, 그 모양에서 벗어난 시각과 대화를 찾습니다.
- "늘 켜져 있는 대화"는 시간대 수(`COUNT_DISTINCT`)와 간격의 흩어짐으로 찾되, 정상 서버 동작도 그렇게 보인다는 걸 기억합니다.
- 기록 하나의 길이는 활성 시간 제한(이번엔 300초)에서 끊기니, 긴 연결은 같은 쌍의 기록 수와 길이의 합으로 찾습니다. 한 주소는 양쪽 방향으로 모으고, 기록 수·패킷·바이트를 함께 봅니다.
- 처음 보는 목적지, 쓰는 장비가 하나뿐인 포트, 한 밤에만 있었던 사내 이동이 좋은 단서입니다. 단서는 결론이 아니라 다음 질문입니다.

## 복습 문제 { #review }

**문제 1. (적재 확인)** 동료가 같은 데이터를 넣었더니 문서 수는 104,048개로 맞는데 바이트 합계가 원본의 정확히 1,000분의 1 근처였습니다. 무엇을 의심하겠습니까?

??? success "정답과 해설"
    nfdump를 `-N` 없이 실행해 바이트가 `58.2 M`처럼 **줄인 글자**로 나왔고, 적재 스크립트가 그걸 숫자로 바꾸면서 단위를 잃었거나 잘못 바꿨을 가능성이 큽니다(예: `58.2 M`을 58.2나 58,200으로). 문서 몇 건을 골라 원본의 `-N` 출력과 맞대어 보고, `-N`으로 다시 넣습니다. 개수만 맞는다고 안심하면 안 되는 이유예요.

**문제 2. (시간대)** 5절의 첫 질의(시간대 없음)만 본 동료가 "수요일에 사내 전송이 튀었다, 수요일 업무 시간 기록을 보자"고 합니다. 무엇이 잘못됐고, 어떻게 바로잡나요?

??? success "정답과 해설"
    ES|QL의 `DATE_TRUNC`가 UTC로 하루를 나눠서, KST 목요일 02~03시의 일이 UTC 수요일(17~18시)에 묶였습니다. 수요일 업무 시간을 뒤지면 아무것도 못 찾아요. `SET time_zone = "Asia/Seoul";`(Kibana라면 `dateFormat:tz`)로 다시 묶거나, 처음부터 결과에 시간대를 붙여 적습니다. 그리고 현장 사람들과 대화할 때는 현장 시간대로 말해요.

**문제 3. (늘 켜진 대화)** 7절 결과에서 도메인 컨트롤러가 외부 DNS 서버(`192.0.2.53`)와 168시간 모두 대화했습니다. 이것도 비컨으로 봐야 할까요?

??? success "정답과 해설"
    "늘 있다"는 점은 같지만, 그 자체로는 비컨의 근거가 되지 않습니다. 도메인 컨트롤러가 사내 PC들의 DNS 질의를 외부로 넘기는 건 정상 역할이고, 그림 3에서 보듯 **사람의 리듬을 따라** 낮에 많고 밤에 적으며, 간격도 크게 흩어져 있어요(표준편차 234.8초). 다만 목적지가 회사가 지정한 DNS 서버가 맞는지는 설정으로 확인합니다. 정상 역할을 하는 서버를 거쳐 나가는 DNS 터널 같은 공격도 있으니, 질의 내용(DNS 로그, 2.7강)으로 확인하는 단계가 남아 있어요.

**문제 4. (간격)** 비컨 후보의 간격이 평균 60초, 표준편차 3.5초였습니다. 공격 도구가 흔들림을 50%로 크게 주면 이 방법은 어떻게 될까요? 그래도 남는 단서는?

??? success "정답과 해설"
    간격이 30~90초로 넓게 흩어져 표준편차가 커지므로 "규칙적인 간격"이라는 단서는 약해집니다. 그래도 ① 밤낮·요일 없이 늘 나타난다는 점(시간대 수, 그림 3의 평평한 모양), ② 한 번에 오가는 양이 작고 비슷하다는 점, ③ 처음 나타난 시각이 분명하다는 점(새 목적지), ④ 그 주소를 쓰는 장비가 하나뿐이라는 점은 남아요. 하나의 지표에 기대지 말고 여러 지표를 함께 봅니다.

**문제 5. (드문 포트)** 8절에서 22번 포트로 나간 기록이 529.5MB였습니다. "SSH로 나갔으니 암호화돼서 무엇을 보냈는지 알 수 없다. 조사 끝"이라는 의견에 어떻게 답하겠습니까?

??? success "정답과 해설"
    내용은 플로우로 알 수 없지만 할 수 있는 일은 많습니다. 시각(토 03:02부터), 기록 10개의 양과 간격(파일 여러 개를 차례로 보낸 모양인지), 보낸 쪽과 받은 쪽의 비율(3.2강의 행동의 모양), 그 주소를 처음 본 시각, 같은 PC의 앞선 활동(목요일에 받은 약 0.5GB와 양이 비슷한지)을 정리하고, 그 PC의 셸·프로세스 기록, 압축 파일 생성 흔적, 방화벽과 프록시 기록, 받은 쪽 주소의 소유자 정보를 요청합니다. "내용이 없다"는 결론의 끝이 아니라 **다른 증거로 넘어갈 지점**이에요.

**문제 6. (그림 읽기)** 그림 2의 세 칸은 세로축 눈금이 서로 다릅니다. 이 그림만 보고 "나가는 양이 들어오는 양보다 많다"고 말한 동료에게 무엇을 짚어 주겠습니까?

??? success "정답과 해설"
    칸마다 눈금이 달라서(들어옴은 60MB, 나감은 600MB까지) 막대 높이로 칸끼리 양을 비교하면 안 됩니다. 칸 사이의 비교는 5절의 일별 표처럼 **숫자로** 합니다. 일주일 합계로는 들어옴이 훨씬 많아요(평일마다 약 450MB). 그림은 칸 안의 모양(리듬과 튀는 곳)을 보는 용도로 쓰고, 양의 비교는 표로 확인합니다.

**문제 7. (단서 정리)** 11절의 단서 표에서 "목요일 새벽의 사내 이동"을 3.5강에서 확인하려면 코어 스위치 플로우만으로 충분할까요?

??? success "정답과 해설"
    충분하지 않을 수 있습니다. 코어 스위치는 **구간 사이**의 트래픽만 봐요(3.2강 2.1절). 사용자 PC끼리, 즉 `10.10.6.0/24` 안에서 오간 것은 코어 플로우에 없습니다. 그래서 공격자가 사용자 구간 안에서 다른 PC로 옮겨 다녔다면 그 부분이 빠져요. 사용자 구간 센서의 플로우(이번 실습의 `flows/user`), 단말의 로그온·프로세스 기록, 서버의 인증 기록을 함께 봐야 합니다. 3.5강에서 바로 이 빈틈을 확인합니다.

## 참고 자료 { #references }

- 작업 환경에서 쓴 도구: nfdump·nfpcapd 1.7.3, Elasticsearch 9.4.3(공식 Docker 이미지, 단일 노드), 파이썬 3 표준 라이브러리, matplotlib 3.11(그림). 실행 결과는 2026-12-09에 얻었습니다.
- Elastic, [ES|QL 설명서](https://www.elastic.co/docs/explore-analyze/query-filter/languages/esql), [DATE_TRUNC](https://www.elastic.co/docs/reference/query-languages/esql/functions-operators/date-time-functions/date_trunc), [SET 지시어와 time_zone](https://www.elastic.co/docs/reference/query-languages/esql/directives/set), [COUNT_DISTINCT](https://www.elastic.co/docs/reference/query-languages/esql/functions-operators/aggregation-functions/count_distinct). 확인: 2026-12-09.
- Elastic, [Use ES|QL in Kibana](https://www.elastic.co/docs/explore-analyze/query-filter/languages/esql-kibana)(시간 필터, `dateFormat:tz`), [Lens visualizations using ES|QL queries](https://www.elastic.co/docs/explore-analyze/visualize/esorql), [Kibana advanced settings](https://www.elastic.co/docs/reference/kibana/advanced-settings). 확인: 2026-12-09.
- Elastic, [NetFlow Records Integration](https://www.elastic.co/docs/reference/integrations/netflow). 확인: 2026-12-09.
- 이 사이트의 [비코닝과 C2 탐지](../../../network/beaconing-c2.md).

!!! note "이 페이지에 대하여"
    여러 학습 자료를 바탕으로 직접 다시 쓴 개인 학습 노트입니다. 연습 데이터, 적재 스크립트, 그림은 직접 만들었고, 사례와 주소는 가상입니다.
