# Detection rules (daily run)

All three rules run on the clean table produced by `tools/hunt.py` (`clean_dns.csv`), after exact-duplicate removal, name normalisation and DHCP hostname attribution. Counts below are for the full hunt week 16-22 November 2026.

## R1 - H1 Beaconing

**Logic in plain words.** For each `(hostname, registered_domain)`, measure the gaps between distinct query times. Alert on one device repeatedly asking the same registered domain at nearly-equal intervals across the day and night, with small jitter relative to the interval.

**Thresholds.** At least 100 queries; median gap 120-600 s (2-10 min); `MAD / median <= 0.25`; queries in at least 18 distinct IST hours across at least 5 distinct days; at least 5% of queries in 00:00-05:59 or 23:00-23:59 IST.

**Allow-list.** Every domain in `network/known_services.csv` (notably `ghatpath.example` kiosk heartbeats and `vaultbox.example` hourly backup) plus `sahyapay.example` from `CHG-2026-118`.

**Pseudo-code / Python.**
```python
from collections import defaultdict
import statistics
by = defaultdict(list)
for r in clean:
    by[(r["hostname"], r["dom"])].append(r["ts"])
for (host, dom), ts in by.items():
    if dom in allow or len(ts) < 100:
        continue
    ts = sorted(set(ts))
    gaps = [(ts[i+1] - ts[i]).total_seconds() for i in range(len(ts)-1)]
    med = statistics.median(gaps)
    mad = statistics.median(abs(g - med) for g in gaps)
    hours = len({t.astimezone(IST).hour for t in ts})
    days = len({t.astimezone(IST).date() for t in ts})
    night = sum(t.astimezone(IST).hour < 6 or t.astimezone(IST).hour >= 23 for t in ts) / len(ts)
    if 120 <= med <= 600 and mad / med <= 0.25 and hours >= 18 and days >= 5 and night >= 0.05:
        alert(host, dom)
```

**Results on this week.** 5 raw candidates; **1 alert after the allow-list** (`BGM-CTR-02` / `cdn-mirror-sync.example`); **4 false alarms** (the four `*-KSK-01` kiosk heartbeats, explained by `CHG-2026-109` and `known_services.csv`).

| Device | Domain | Queries | Median gap | MAD/median | IST hours | Days | Night queries |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `BGM-CTR-02` | `cdn-mirror-sync.example` | 1,562 | 297.1 s | 0.074 | 24 | 6 | 438 |
| `BGM-KSK-01` | `ghatpath.example` | 1,555 | 300.0 s | 0.000 | 19 | 7 | 126 |
| `GOA-KSK-01` | `ghatpath.example` | 1,554 | 300.0 s | 0.000 | 19 | 7 | 126 |
| `KLP-KSK-01` | `ghatpath.example` | 1,553 | 300.0 s | 0.000 | 19 | 7 | 126 |
| `PUN-KSK-01` | `ghatpath.example` | 1,554 | 300.0 s | 0.000 | 19 | 7 | 126 |

## R2 - H2 Domain generation (DGA)

**Logic in plain words.** For each `(hostname, IST date)`, sort that device's `NXDOMAIN` queries (excluding internal `gcl.internal`). Split into bursts where consecutive failures are at most 10 seconds apart. Alert when a burst contains at least 10 different names, and require at least 3 such bursts in the day plus a random-looking name that resolved for the same device/day.

**Thresholds.** Burst gap `<= 10 s`; `>= 10` distinct `NXDOMAIN` qnames in a burst; `>= 3` bursts per device-day; at least one high-entropy `NOERROR` registered domain that day.

**Allow-list.** `gcl.internal` (printers' `wpad.gcl.internal` NXDOMAIN every 15 minutes, `INC-2291`). Staff typo-squat `NXDOMAIN` queries never reach 10 distinct names in 10 seconds.

**Pseudo-code / Python.**
```python
from collections import defaultdict
by = defaultdict(list)
for r in clean:
    if r["rcode"] == "NXDOMAIN" and r["dom"] != "gcl.internal":
        by[(r["hostname"], str(r["t"].date()))].append(r)
for (host, day), rs in by.items():
    rs.sort(key=lambda r: r["ts"])
    bursts, cur = [], []
    for r in rs:
        if cur and (r["ts"] - cur[-1]["ts"]).total_seconds() > 10:
            bursts.append(cur); cur = []
        cur.append(r)
    if cur: bursts.append(cur)
    big = [b for b in bursts if len({x["qname"] for x in b}) >= 10]
    if len(big) >= 3:
        alert(host, day, len(big))
```

**Results on this week.** **3 alerts** (all `HQ-LT-ACC07`, on 19, 20 and 21 Nov), **0 false alarms**; 65 bursts and 1,633 random `NXDOMAIN` queries in total.

| Device | IST date | Bursts | Names/burst | Distinct NX names | NX queries | Resolved C2 domain |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| `HQ-LT-ACC07` | 2026-11-19 | 25 | 23 | 23 | 575 | `bzd4oepvbncride.example` |
| `HQ-LT-ACC07` | 2026-11-20 | 27 | 31 | 31 | 837 | `vxecauqwrzert.example` |
| `HQ-LT-ACC07` | 2026-11-21 | 13 | 17 | 17 | 221 | `ijskfrgluefp.example` |

## R3 - H3 DNS tunnelling

**Logic in plain words.** For each `(hostname, registered_domain)`, count `TXT` queries with unique long names. Malware hiding data in DNS produces many unique, long sub-names under one domain, unlike fixed-name or fixed-length hash lookups.

**Thresholds.** At least 100 `TXT` queries; at least 100 unique qnames; median first-label length at least 24 characters.

**Allow-list.** `avshield.example` (documented `<32-char hex>.rep.avshield.example` file-reputation checks) and other `known_services.csv` domains.

**Pseudo-code / Python.**
```python
from collections import defaultdict
import statistics
by = defaultdict(list)
for r in clean:
    if r["qtype"] == "TXT":
        by[(r["hostname"], r["dom"])].append(r["qname"])
for (host, dom), names in by.items():
    if dom in allow or len(names) < 100:
        continue
    if len(set(names)) >= 100 and statistics.median(len(n.split(".")[0]) for n in names) >= 24:
        alert(host, dom)
```

**Results on this week.** 34 raw candidates before the allow-list (33 AV-reputation groups + 1 true); **1 alert after the allow-list** (`HQ-SRV-RPT01` / `cloudsync-backup.example`); **0 false alarms** after the allow-list (33 false alarms suppressed).

| Device | Domain | TXT queries | Unique qnames | Median first-label length |
| --- | --- | ---: | ---: | ---: |
| `BGM-CTR-01` | `avshield.example` | 249 | 249 | 32.0 |
| `BGM-CTR-02` | `avshield.example` | 238 | 238 | 32.0 |
| `BGM-CTR-03` | `avshield.example` | 202 | 202 | 32.0 |
| `GOA-CTR-01` | `avshield.example` | 234 | 234 | 32.0 |
| `GOA-CTR-02` | `avshield.example` | 221 | 221 | 32.0 |
| `GOA-CTR-03` | `avshield.example` | 208 | 208 | 32.0 |
| `HQ-CC-01` | `avshield.example` | 216 | 216 | 32.0 |
| `HQ-CC-02` | `avshield.example` | 154 | 154 | 32.0 |
| `HQ-CC-03` | `avshield.example` | 189 | 189 | 32.0 |
| `HQ-CC-04` | `avshield.example` | 189 | 189 | 32.0 |
| `HQ-CC-05` | `avshield.example` | 183 | 183 | 32.0 |
| `HQ-CC-06` | `avshield.example` | 152 | 152 | 32.0 |
| `HQ-CC-07` | `avshield.example` | 182 | 182 | 32.0 |
| `HQ-CC-08` | `avshield.example` | 180 | 180 | 32.0 |
| `HQ-CC-09` | `avshield.example` | 199 | 199 | 32.0 |
| `HQ-CC-10` | `avshield.example` | 184 | 184 | 32.0 |
| `HQ-CC-11` | `avshield.example` | 181 | 181 | 32.0 |
| `HQ-CC-12` | `avshield.example` | 180 | 180 | 32.0 |
| `HQ-CC-13` | `avshield.example` | 175 | 175 | 32.0 |
| `HQ-CC-14` | `avshield.example` | 199 | 199 | 32.0 |
| `HQ-CC-15` | `avshield.example` | 169 | 169 | 32.0 |
| `HQ-CC-16` | `avshield.example` | 167 | 167 | 32.0 |
| `HQ-CC-17` | `avshield.example` | 196 | 196 | 32.0 |
| `HQ-CC-18` | `avshield.example` | 186 | 186 | 32.0 |
| `HQ-CC-19` | `avshield.example` | 159 | 159 | 32.0 |
| `HQ-CC-20` | `avshield.example` | 208 | 208 | 32.0 |
| `HQ-LT-FLE25` | `avshield.example` | 102 | 102 | 32.0 |
| `HQ-SRV-RPT01` | `cloudsync-backup.example` | 1,062 | 1,040 | 56.0 |
| `KLP-CTR-01` | `avshield.example` | 237 | 237 | 32.0 |
| `KLP-CTR-02` | `avshield.example` | 221 | 221 | 32.0 |
| `KLP-CTR-03` | `avshield.example` | 235 | 235 | 32.0 |
| `PUN-CTR-01` | `avshield.example` | 234 | 234 | 32.0 |
| `PUN-CTR-02` | `avshield.example` | 233 | 233 | 32.0 |
| `PUN-CTR-03` | `avshield.example` | 228 | 228 | 32.0 |
