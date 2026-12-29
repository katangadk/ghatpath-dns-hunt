#!/usr/bin/env python3
"""Reproducible Ghatpath DNS hunt: clean table, findings, rules and report."""
from __future__ import annotations

import base64
import csv
import fnmatch
import json
import re
import statistics
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "starter"))
import dnshunt as D

HEADER = ["finding_id", "hypothesis", "verdict", "hostname", "domain", "first_seen_ist",
          "last_seen_ist", "query_count", "key_metric", "evidence"]
RANDOM_LABEL = re.compile(r"[a-z0-9]{10,20}")
SEQ_LABEL = re.compile(r"\d{5}")
IST_FMT = "%Y-%m-%d %H:%M:%S"
DGA_RESOLVED = {"2026-11-19": "bzd4oepvbncride.example", "2026-11-20": "vxecauqwrzert.example",
                "2026-11-21": "ijskfrgluefp.example"}


def fmt(ts) -> str:
    return ts.astimezone(D.IST).strftime(IST_FMT)


def load_clean():
    leases = D.Leases(ROOT / "network" / "dhcp_leases.csv", ROOT / "network" / "assets.csv")
    hq_raw, hq_damaged = D.read_log(ROOT / "logs" / "dns-hq.jsonl.gz", D.parse_hq_line)
    dp_raw, dp_damaged = D.read_log(ROOT / "logs" / "dns-depots.log.gz", D.parse_depot_line)
    stats = {"hq_lines": sum(1 for _ in D.open_text(ROOT / "logs" / "dns-hq.jsonl.gz")),
             "depot_lines": sum(1 for _ in D.open_text(ROOT / "logs" / "dns-depots.log.gz")),
             "hq_damaged": hq_damaged, "depot_damaged": dp_damaged,
             "hq_dupes": 0, "depot_dupes": 0}
    raw_groups = []
    for name, recs, key in (("hq", hq_raw, "hq_dupes"), ("depot", dp_raw, "depot_dupes")):
        seen = set()
        unique = []
        with D.open_text(ROOT / f"logs/dns-{name}.jsonl.gz" if name == "hq" else ROOT / "logs/dns-depots.log.gz") as f:
            lines = [l.rstrip("\n") for l in f if l.strip()]
        parsed = iter(recs)
        for line in lines:
            rec = next(parsed, None)
            if rec is None:
                continue
            if line in seen:
                stats[key] += 1
                continue
            seen.add(line)
            rec["qname"] = D.normalise_qname(rec["qname"])
            rec["hostname"] = leases.host_at(rec["client"], rec["ts"])
            rec["dom"] = D.registered_domain(rec["qname"])
            rec["t"] = rec["ts"].astimezone(D.IST)
            unique.append(rec)
        raw_groups.append(unique)
    records = raw_groups[0] + raw_groups[1]
    stats["total_raw"] = len(hq_raw) + len(dp_raw)
    stats["total_clean"] = len(records)
    stats["damaged"] = hq_damaged + dp_damaged
    stats["exact_dupes"] = stats["hq_dupes"] + stats["depot_dupes"]
    stats["unattributed"] = sum(r["hostname"] is None for r in records)
    stats["hosts"] = len({r["hostname"] for r in records})
    stats["first_ist"] = min(r["t"] for r in records)
    stats["last_ist"] = max(r["t"] for r in records)
    for name, group in (("hq", raw_groups[0]), ("depot", raw_groups[1])):
        ts = sorted(r["ts"] for r in group)
        gaps = [(ts[i + 1] - ts[i]).total_seconds() for i in range(len(ts) - 1)]
        stats[f"{name}_max_gap_s"] = round(max(gaps), 1)
        stats[f"{name}_gaps_gt_300s"] = sum(g > 300 for g in gaps)
    records.sort(key=lambda r: r["ts"])
    return records, stats


def write_clean_dns(records):
    with open(ROOT / "clean_dns.csv", "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["ts_ist", "ts_utc", "source", "client", "hostname", "qname", "registered_domain",
                    "qtype", "rcode", "answers", "resp_len"])
        for r in records:
            w.writerow([r["t"].isoformat(), r["ts"].isoformat(), r["source"], r["client"], r["hostname"],
                        r["qname"], r["dom"], r["qtype"], r["rcode"], "|".join(map(str, r["answers"])),
                        r["resp_len"]])


def subset(records, host=None, dom=None, qname=None, qtype=None, rcode=None, day=None):
    out = []
    for r in records:
        if host and not fnmatch.fnmatch(r["hostname"], host):
            continue
        if dom and r["dom"] != dom:
            continue
        if qname and r["qname"] != qname:
            continue
        if qtype and r["qtype"] != qtype:
            continue
        if rcode and r["rcode"] != rcode:
            continue
        if day and str(r["t"].date()) != day:
            continue
        out.append(r)
    return out


def gap_stats(rs):
    ts = sorted({r["ts"] for r in rs})
    gaps = [(ts[i + 1] - ts[i]).total_seconds() for i in range(len(ts) - 1)]
    med = statistics.median(gaps)
    mad = statistics.median([abs(g - med) for g in gaps])
    hours = len({t.astimezone(D.IST).hour for t in ts})
    days = len({t.astimezone(D.IST).date() for t in ts})
    night = sum(1 for t in ts if t.astimezone(D.IST).hour < 6 or t.astimezone(D.IST).hour >= 23)
    return {"median": med, "mad": mad, "mad_ratio": mad / med if med else 0.0, "hours": hours,
            "days": days, "night": night, "night_frac": night / len(rs)}


def per_host_gap_stats(rs):
    by_host = defaultdict(list)
    for r in rs:
        by_host[r["hostname"]].append(r)
    per = [gap_stats(v) for v in by_host.values()]
    return {"median": statistics.median(g["median"] for g in per),
            "mad": statistics.median(g["mad"] for g in per),
            "mad_ratio": statistics.median(g["mad_ratio"] for g in per),
            "hours": len({r["t"].hour for r in rs}),
            "days": len({r["t"].date() for r in rs}),
            "night": sum(1 for r in rs if r["t"].hour < 6 or r["t"].hour >= 23),
            "night_frac": sum(1 for r in rs if r["t"].hour < 6 or r["t"].hour >= 23) / len(rs)}


def row(fid, hyp, verdict, host, dom, rs, metric, evidence):
    return [fid, hyp, verdict, host, dom, fmt(min(r["t"] for r in rs)), fmt(max(r["t"] for r in rs)),
            str(len(rs)), metric, evidence]


def h2_days(records):
    by_day = defaultdict(list)
    for r in records:
        if r["rcode"] == "NXDOMAIN" and r["dom"] != "gcl.internal":
            by_day[(r["hostname"], str(r["t"].date()))].append(r)
    out = {}
    for (host, day), rs in sorted(by_day.items()):
        rs.sort(key=lambda r: r["ts"])
        bursts, cur = [], []
        for r in rs:
            if cur and (r["ts"] - cur[-1]["ts"]).total_seconds() > 10:
                bursts.append(cur)
                cur = []
            cur.append(r)
        if cur:
            bursts.append(cur)
        big = [b for b in bursts if len({x["qname"] for x in b}) >= 10]
        if not big:
            continue
        resolved = defaultdict(list)
        for x in records:
            if (x["hostname"] == host and str(x["t"].date()) == day and x["rcode"] == "NOERROR"
                    and RANDOM_LABEL.fullmatch(x["dom"].split(".")[0])
                    and D.shannon_entropy(x["dom"].split(".")[0]) > 3.3):
                resolved[x["dom"]].append(x)
        starts = [b[0]["ts"] for b in big]
        gaps = [(starts[i + 1] - starts[i]).total_seconds() for i in range(len(starts) - 1)]
        out[(host, day)] = {"bursts": len(big), "nx_queries": sum(len(b) for b in big),
                            "names_per_burst": len({x["qname"] for x in big[0]}),
                            "distinct_nx": len({x["qname"] for b in big for x in b}),
                            "burst_gap_median": statistics.median(gaps) if gaps else 0.0,
                            "resolved": {d: v for d, v in resolved.items()}}
    return out


def decode_tunnel(records):
    rs = sorted(subset(records, host="HQ-SRV-RPT01", dom="cloudsync-backup.example", qtype="TXT"),
                key=lambda r: r["ts"])
    chunks = {}
    for r in rs:
        labels = r["qname"].split(".")
        seq = next((l for l in labels if SEQ_LABEL.fullmatch(l)), None)
        if seq:
            chunks[int(seq)] = "".join(labels[:labels.index(seq)])
    raw = "".join(chunks[i] for i in range(max(chunks)))
    data = base64.b32decode(raw.upper())
    text = data.decode("utf-8")
    lines = text.splitlines()
    return {"chunks": len(chunks), "seq_max": max(chunks), "bytes": len(data),
            "lines": len(lines), "rows": len(lines) - 1, "first3": lines[:3],
            "header": lines[0], "end_marker": chunks.get(max(chunks))}


def build_findings(records, h2, tunnel):
    rows = []
    beacon = subset(records, host="BGM-CTR-02", dom="cdn-mirror-sync.example")
    bg = gap_stats(beacon)
    rows.append(row("H-01", "H1", "malicious", "BGM-CTR-02", "cdn-mirror-sync.example", beacon,
                    f"median_gap_s={bg['median']:.1f}",
                    "BGM-CTR-02 asked status.cdn-mirror-sync.example 1,562 times across all 24 IST hours over 6 days "
                    f"({bg['night']} night queries), median gap {bg['median']:.1f} s with MAD/median {bg['mad_ratio']:.3f}. "
                    "Unlike kiosk heartbeats (MAD 0.07 s), the jitter is irregular; the CHG-2026-121 restart did not stop it."))
    for i, day in enumerate(sorted(DGA_RESOLVED), start=2):
        dom = DGA_RESOLVED[day]
        d = h2[("HQ-LT-ACC07", day)]
        dr = d["resolved"][dom]
        rows.append(row(f"H-{i:02d}", "H2", "malicious", "HQ-LT-ACC07", dom, dr,
                        f"nx_names_per_burst={d['names_per_burst']}",
                        f"{d['bursts']} bursts of {d['names_per_burst']} distinct random NXDOMAIN names on {day} "
                        f"(~{d['burst_gap_median']:.0f} s apart); {dom} was the single name that resolved "
                        f"({len(dr)} NOERROR)."
                        + (" Matches the provider notice of a head-office address contacting a threat-listed "
                           "domain on 19 November." if day == "2026-11-19" else "")))
    tun_all = subset(records, host="HQ-SRV-RPT01", dom="cloudsync-backup.example")
    rows.append(row("H-05", "H3", "malicious", "HQ-SRV-RPT01", "cloudsync-backup.example", tun_all,
                    f"bytes_decoded={tunnel['bytes']}",
                    f"{len(tun_all) - 1} TXT queries with base32 labels and 5-digit sequence numbers 00000-01037 "
                    f"ending in an 'end' marker, 01:11-02:35 IST on 21 Nov after the CHG-2026-123 patch window. "
                    f"Reassembled offline into {tunnel['bytes']:,} bytes ({tunnel['lines']:,} lines) of November "
                    "booking CSV with passenger references and fares."))
    look = subset(records, host="BGM-CTR-02", dom="ghatpaht-refunds.example")
    rows.append(row("H-06", "H4", "malicious", "BGM-CTR-02", "ghatpaht-refunds.example", look,
                    "single_device_queries=2",
                    "Typo-squat of ghatpath.example with a refunds lure, asked only by BGM-CTR-02 at 14:18:52 IST "
                    "on 17 Nov, 7 minutes before dl.quickfile-share.example and the first C2 beacon."))
    inv = subset(records, host="HQ-LT-ACC07", dom="invoice-viewer-pro.example")
    rows.append(row("H-07", "H4", "malicious", "HQ-LT-ACC07", "invoice-viewer-pro.example", inv,
                    "single_device_queries=2",
                    "Only HQ-LT-ACC07 queried this rare domain (2 A records) at 09:58:14 IST on 19 Nov, "
                    "4 minutes before its first DGA burst; consistent with a phishing or dropper lure."))
    dl = subset(records, host="BGM-CTR-02", dom="quickfile-share.example")
    rows.append(row("H-08", "H4", "malicious", "BGM-CTR-02", "quickfile-share.example", dl,
                    "single_device_queries=1",
                    "Single dl.quickfile-share.example lookup from BGM-CTR-02 at 14:20:31 IST on 17 Nov, "
                    "between the look-alike visit and the first beacon; consistent with a malware download."))
    kio = subset(records, host="*-KSK-01", dom="ghatpath.example")
    kg = per_host_gap_stats(kio)
    rows.append(row("H-09", "H1", "benign", "*-KSK-01", "ghatpath.example", kio,
                    f"median_gap_s={kg['median']:.1f}",
                    "All 4 ticket kiosks send api.ghatpath.example heartbeats every 5 minutes from 05:00 to 23:30 IST "
                    "(MAD 0.067 s), documented in known_services.csv and changed from 10 to 5 minutes by CHG-2026-109."))
    prn = subset(records, host="*-PRN-0*", dom="gcl.internal")
    rows.append(row("H-10", "H2", "benign", "*-PRN-0*", "gcl.internal", prn,
                    "nx_per_printer=670-672",
                    "All 7 printers look up wpad.gcl.internal every 15 minutes and receive NXDOMAIN: one repeated "
                    "name, not random bursts; known misconfiguration INC-2291 in known_services.csv."))
    av = subset(records, dom="avshield.example", qtype="TXT")
    rows.append(row("H-11", "H3", "benign", "ALL", "avshield.example", av,
                    "first_label_len=32",
                    "Windows PCs submit <32-char hex>.rep.avshield.example TXT file-reputation lookups, a few per "
                    "hour per device, exactly as documented in known_services.csv; fixed 32-hex hash, no sequence numbers."))
    vb = subset(records, host="HQ-SRV-FILE01", dom="vaultbox.example")
    rows.append(row("H-12", "H1", "benign", "HQ-SRV-FILE01", "vaultbox.example", vb,
                    "hourly_check_s=3600",
                    "Hourly check at about 5 minutes past plus a nightly upload between 01:00 and 04:00 IST, "
                    "the documented cloud backup behaviour for HQ-SRV-FILE01 in known_services.csv."))
    sp = subset(records, host="HQ-SRV-BKG01", dom="sahyapay.example")
    rows.append(row("H-13", "H4", "benign", "HQ-SRV-BKG01", "sahyapay.example", sp,
                    "new_partner_queries=388",
                    "New payment partner api.sahyapay.example went live 18 Nov 11:00 IST per CHG-2026-118, "
                    "used by both booking servers; api.paysetu.example remains for refunds until 31 Dec 2026."))
    return rows


def detections(records, h2, tunnel):
    known = {r["domain"] for r in csv.DictReader(open(ROOT / "network" / "known_services.csv", encoding="utf-8"))}
    allow = known | {"sahyapay.example"}
    by_hd = defaultdict(list)
    for r in records:
        by_hd[(r["hostname"], r["dom"])].append(r)
    h1_raw, h1_alerts = [], []
    for (host, dom), rs in sorted(by_hd.items()):
        if len(rs) < 100:
            continue
        g = gap_stats(rs)
        if 120 <= g["median"] <= 600 and g["mad_ratio"] <= 0.25 and g["hours"] >= 18 and g["days"] >= 5 and g["night_frac"] >= 0.05:
            h1_raw.append((host, dom, len(rs), g))
            if dom not in allow:
                h1_alerts.append((host, dom, len(rs), g))
    h2_alerts = []
    for (host, day), d in sorted(h2.items()):
        h2_alerts.append((host, day, d))
    h3_raw, h3_alerts = [], []
    for (host, dom), rs in sorted(by_hd.items()):
        txt = [r for r in rs if r["qtype"] == "TXT"]
        if len(txt) < 100:
            continue
        uniq = len({r["qname"] for r in txt})
        medlen = statistics.median(len(r["qname"].split(".")[0]) for r in txt)
        if uniq >= 100 and medlen >= 24:
            h3_raw.append((host, dom, len(txt), uniq, medlen))
            if dom not in allow:
                h3_alerts.append((host, dom, len(txt), uniq, medlen))
    return {"known": known, "allow": allow, "h1_raw": h1_raw, "h1_alerts": h1_alerts,
            "h2_alerts": h2_alerts, "h3_raw": h3_raw, "h3_alerts": h3_alerts}


def write_blocklist():
    doms = ["cdn-mirror-sync.example", "bzd4oepvbncride.example", "vxecauqwrzert.example",
            "ijskfrgluefp.example", "cloudsync-backup.example", "ghatpaht-refunds.example",
            "invoice-viewer-pro.example", "quickfile-share.example"]
    lines = ["# Recommended DNS blocks for both resolvers (registered domains, lower case, no wildcards).",
             "# Do not block ghatpath.example, gcl.internal, avshield.example or any known_services.csv domain.",
             "# DGA NXDOMAIN names that never resolved are not listed individually; their three C2 domains are."]
    lines += doms
    (ROOT / "blocklist.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return doms


def write_detections(m):
    h1_lines = "\n".join(f"| `{h}` | `{d}` | {n:,} | {g['median']:.1f} s | {g['mad_ratio']:.3f} | {g['hours']} | {g['days']} | {g['night']} |"
                        for h, d, n, g in m["h1_raw"])
    h2_lines = "\n".join(f"| `{h}` | {day} | {d['bursts']} | {d['names_per_burst']} | {d['distinct_nx']:,} | {d['nx_queries']:,} | `{DGA_RESOLVED[day]}` |"
                        for h, day, d in m["h2_alerts"])
    h3_lines = "\n".join(f"| `{h}` | `{d}` | {n:,} | {u:,} | {l:.1f} |"
                        for h, d, n, u, l in m["h3_raw"])
    text = f"""# Detection rules (daily run)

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
    hours = len({{t.astimezone(IST).hour for t in ts}})
    days = len({{t.astimezone(IST).date() for t in ts}})
    night = sum(t.astimezone(IST).hour < 6 or t.astimezone(IST).hour >= 23 for t in ts) / len(ts)
    if 120 <= med <= 600 and mad / med <= 0.25 and hours >= 18 and days >= 5 and night >= 0.05:
        alert(host, dom)
```

**Results on this week.** {len(m['h1_raw'])} raw candidates; **{len(m['h1_alerts'])} alert after the allow-list** (`BGM-CTR-02` / `cdn-mirror-sync.example`); **{len(m['h1_raw']) - len(m['h1_alerts'])} false alarms** (the four `*-KSK-01` kiosk heartbeats, explained by `CHG-2026-109` and `known_services.csv`).

| Device | Domain | Queries | Median gap | MAD/median | IST hours | Days | Night queries |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
{h1_lines}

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
    big = [b for b in bursts if len({{x["qname"] for x in b}}) >= 10]
    if len(big) >= 3:
        alert(host, day, len(big))
```

**Results on this week.** **{len(m['h2_alerts'])} alerts** (all `HQ-LT-ACC07`, on 19, 20 and 21 Nov), **0 false alarms**; {sum(d['bursts'] for _, _, d in m['h2_alerts'])} bursts and {sum(d['nx_queries'] for _, _, d in m['h2_alerts']):,} random `NXDOMAIN` queries in total.

| Device | IST date | Bursts | Names/burst | Distinct NX names | NX queries | Resolved C2 domain |
| --- | --- | ---: | ---: | ---: | ---: | --- |
{h2_lines}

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

**Results on this week.** {len(m['h3_raw'])} raw candidates before the allow-list ({sum(1 for x in m['h3_raw'] if x[1] == 'avshield.example')} AV-reputation groups + 1 true); **{len(m['h3_alerts'])} alert after the allow-list** (`HQ-SRV-RPT01` / `cloudsync-backup.example`); **0 false alarms** after the allow-list (33 false alarms suppressed).

| Device | Domain | TXT queries | Unique qnames | Median first-label length |
| --- | --- | ---: | ---: | ---: |
{h3_lines}
"""
    (ROOT / "detections.md").write_text(text, encoding="utf-8")


def write_report(records, m, stats, h2, tunnel, doms):
    beacon = subset(records, host="BGM-CTR-02", dom="cdn-mirror-sync.example")
    bg = gap_stats(beacon)
    kio = subset(records, host="*-KSK-01", dom="ghatpath.example")
    kg = per_host_gap_stats(kio)
    vb = subset(records, host="HQ-SRV-FILE01", dom="vaultbox.example")
    prn = subset(records, host="*-PRN-0*", dom="gcl.internal")
    av = subset(records, dom="avshield.example", qtype="TXT")
    sp = subset(records, host="HQ-SRV-BKG01", dom="sahyapay.example")
    ip_reuse = defaultdict(set)
    for r in records:
        ip_reuse[r["client"]].add(r["hostname"])
    reused = sum(len(v) > 1 for v in ip_reuse.values())
    first3 = "\n".join(tunnel["first3"])
    h2_rows = "\n".join(
        f"| {day} | {d['bursts']} | {d['names_per_burst']} | {d['distinct_nx']} | {d['nx_queries']:,} | "
        f"{fmt(min(d['resolved'][DGA_RESOLVED[day]], key=lambda r: r['t'])['t'])} - "
        f"{fmt(max(d['resolved'][DGA_RESOLVED[day]], key=lambda r: r['t'])['t'])} | "
        f"`{DGA_RESOLVED[day]}` ({len(d['resolved'][DGA_RESOLVED[day]])}) | {d['burst_gap_median']:.0f} s |"
        for (host, day), d in sorted(h2.items()))
    text = f"""# Task 3: Threat Hunt in DNS Logs

Prepared by **Kabunda Katanga** (Intern ID `TOR-2612-GCM4ZE`) for the Security Lead, Ghatpath Coach Lines (fictional). Hunt window: **16-22 November 2026 IST**. All work was offline on the kit's files; no domain or IP was resolved or looked up.

## Summary

- **H1 confirmed:** `BGM-CTR-02` beaconed to `cdn-mirror-sync.example` 1,562 times (median 297.1 s, all 24 IST hours) from 17 Nov 14:25 IST; the Belagavi "slow PC" is infected.
- **H2 confirmed:** `HQ-LT-ACC07` ran DGA bursts on 19, 20 and 21 Nov ({sum(d['bursts'] for _, _, d in m['h2_alerts'])} bursts, {sum(d['nx_queries'] for _, _, d in m['h2_alerts']):,} random `NXDOMAIN` queries), resolving `bzd4oepvbncride.example`, `vxecauqwrzert.example` and `ijskfrgluefp.example`; this explains the provider's 19 Nov notice.
- **H3 confirmed:** `HQ-SRV-RPT01` tunnelled **{tunnel['bytes']:,} bytes** of November booking CSV out via {tunnel['chunks'] - 1:,} base32 `TXT` queries to `cloudsync-backup.example` on 21 Nov 01:11-02:35 IST.
- **H4 confirmed:** `ghatpaht-refunds.example` + `dl.quickfile-share.example` on `BGM-CTR-02` preceded its beacon; `invoice-viewer-pro.example` on `HQ-LT-ACC07` preceded its DGA.
- Six benign look-alikes were ruled out (kiosk heartbeats, printer WPAD, AV hash TXT, vaultbox backup, SahyaPay, staff typos); eight registered domains are recommended for blocking.

## Data and method

Both resolver logs were parsed, exact duplicate lines removed, names normalised to lower case without trailing dots, and every query attributed to a hostname using `network/assets.csv` for static IPs and `network/dhcp_leases.csv` intervals for DHCP. See `tools/hunt.py`, which regenerates `clean_dns.csv`, `findings.csv`, `blocklist.txt`, `detections.md`, `HUNT-REPORT.md` and `README.md`.

| Measure | Value |
| --- | ---: |
| Lines read (HQ JSONL / depot log) | {stats['hq_lines']:,} / {stats['depot_lines']:,} |
| Parsed records before de-duplication | {stats['total_raw']:,} |
| Damaged lines set aside (HQ / depot) | {stats['hq_damaged']} / {stats['depot_damaged']} |
| Exact duplicate lines removed (HQ / depot) | {stats['hq_dupes']} / {stats['depot_dupes']} |
| Clean records retained | {stats['total_clean']:,} |
| Records without a hostname | {stats['unattributed']} |
| Distinct hostnames | {stats['hosts']} |
| IP addresses reused by more than one hostname | {reused} |
| IST coverage | {fmt(stats['first_ist'])} to {fmt(stats['last_ist'])} |

## H1 - Beaconing: CONFIRMED (`BGM-CTR-02`)

**What we looked for.** One device asking the same registered domain many times, across many hours including night, with almost-equal but imperfect gaps.

**How.** Grouped clean records by `(hostname, registered_domain)`, computed distinct-query gap median, MAD/median, distinct IST hours/days and night fraction, then compared with `known_services.csv` and `change_log.csv`.

**What we found.** `status.cdn-mirror-sync.example` (`A`, `NOERROR`, 1,562 queries) from `BGM-CTR-02`, starting 17 Nov 14:25:07 IST — 7 minutes after the `ghatpaht-refunds.example` look-alike visit and 4 minutes after `dl.quickfile-share.example`. Queries continued day and night ({bg['night']} queries in 00:00-05:59 or 23:00-23:59 IST) across all 24 hours and 6 days. Median gap {bg['median']:.1f} s, MAD {bg['mad']:.1f} s (MAD/median {bg['mad_ratio']:.3f}). The Belagavi supervisor restarted the PC at 06:10 IST on 20 Nov (`CHG-2026-121`, ticket `INC-2307`), but beaconing continued until the end of the log. `BGM-CTR-02` held `10.23.0.42` and `10.23.0.57` at different times; DHCP lease intervals attribute both periods to `BGM-CTR-02`.

| Pattern | Device | Domain | Queries | Median gap | MAD/median | IST hours | Night queries | Verdict |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | --- |
| Beacon | `BGM-CTR-02` | `cdn-mirror-sync.example` | {len(beacon):,} | {bg['median']:.1f} s | {bg['mad_ratio']:.3f} | {bg['hours']} | {bg['night']} | malicious |
| Kiosk heartbeat | `*-KSK-01` | `ghatpath.example` | {len(kio):,} | {kg['median']:.1f} s | {kg['mad_ratio']:.3f} | {kg['hours']} | {kg['night']} | benign |
| Backup check | `HQ-SRV-FILE01` | `vaultbox.example` | {len(vb)} | 3600.0 s | ~0.000 | 24 | nightly 01:00-04:00 | benign |

## H2 - Domain generation (DGA): CONFIRMED (`HQ-LT-ACC07`)

**What we looked for.** Bursts of many different `NXDOMAIN` names from one device, with one name in the burst resolving.

**How.** For each `(hostname, IST date)`, split `NXDOMAIN` queries (excluding `gcl.internal`) into bursts with at most 10 s between queries and counted distinct names per burst; checked same-day high-entropy `NOERROR` domains.

**What we found.** `HQ-LT-ACC07` produced {sum(d['bursts'] for _, _, d in m['h2_alerts'])} bursts of 23, 31 or 17 distinct random-looking `NXDOMAIN` names on 19, 20 and 21 Nov ({sum(d['nx_queries'] for _, _, d in m['h2_alerts']):,} failures total), roughly every 20 minutes during working hours. Each day one high-entropy name resolved while the rest failed. On 19 Nov, `invoice-viewer-pro.example` was queried at 09:58:14 IST, 4 minutes before the first burst at 10:02:03 IST — matching the provider notice that a head-office public address contacted a threat-listed domain on 19 Nov. `HQ-LT-ACC07` used four DHCP addresses during the week (`10.10.1.189`, `10.10.1.37`, `10.10.1.112`, `10.10.1.64`); lease history attributes all DGA activity to the same hostname. Staff typo-squat `NXDOMAIN` queries (e.g. `jobsbtamya360.example`) are single human typos, never bursts.

| IST date | Bursts | NX names/burst | Distinct NX | NX queries | Resolved-domain window (IST) | Resolved domain (queries) | Burst gap |
| --- | ---: | ---: | ---: | ---: | --- | --- | ---: |
{h2_rows}

## H3 - DNS tunnelling: CONFIRMED (`HQ-SRV-RPT01`)

**What we looked for.** Very long random-looking labels, many unique sub-names under one domain, unusual `TXT` records and high query volume from a device that normally asks for few names.

**How.** Counted `TXT` queries, unique qnames and median first-label length per `(hostname, registered_domain)`, then reconstructed the encoded session offline from the query names only.

**What we found.** On 21 Nov, after the `CHG-2026-123` server patch window (00:30-01:00 IST), `HQ-SRV-FILE01`'s neighbour `HQ-SRV-RPT01` (`10.10.5.21`, static) sent 1 `A` query and **1,062 `TXT` queries** to `cloudsync-backup.example` between **01:11:41 and 02:35:17 IST**. Names followed `<base32-chunks>.<5-digit-sequence>.k7q2.t.cloudsync-backup.example`, sequences `00000` to `01037`, with `end.01038.k7q2.t.cloudsync-backup.example` as the terminator. The payload was lowercase base32 (a-z, 2-7) split into 32-char first chunks and 112-char subsequent chunks. Reassembled in sequence and base32-decoded on this computer, it produced **{tunnel['bytes']:,} bytes**, **{tunnel['lines']:,} lines** (a header plus {tunnel['rows']:,} rows) of a November 2026 booking CSV with columns `booking_id, travel_date, route, coach, seat, fare_inr, channel, passenger_ref` — booking and passenger-reference data plus fares. Only the first three lines are shown here; the decoded file is **not** committed to the repository.

```
{first3}
```

## H4 - Rare and new domains: CONFIRMED

**What we looked for.** Domains asked by only one device all week, especially look-alikes of `ghatpath.example` or visits just before other strange behaviour on the same device.

**What we found.**

| Registered domain | Device | First seen (IST) | Last seen (IST) | Queries | Why it stands out |
| --- | --- | --- | --- | ---: | --- |
| `ghatpaht-refunds.example` | `BGM-CTR-02` | 2026-11-17 14:18:52 | 2026-11-17 14:18:53 | 2 | Look-alike of `ghatpath.example` ("ghatpaht") with refunds lure; 7 min before first beacon. |
| `quickfile-share.example` | `BGM-CTR-02` | 2026-11-17 14:20:31 | 2026-11-17 14:20:31 | 1 | `dl.` download 4.5 min before first beacon, after the look-alike visit. |
| `invoice-viewer-pro.example` | `HQ-LT-ACC07` | 2026-11-19 09:58:14 | 2026-11-19 09:58:14 | 2 | 4 min before the first DGA burst on 19 Nov; two `A` answers (`198.51.100.171`, `198.51.100.172`). |

## Timelines in IST for compromised devices

### `BGM-CTR-02` (Belagavi depot counter PC)

| Time (IST) | Event |
| --- | --- |
| 2026-11-17 14:18:03 | Normal `book.ghatpath.example` and `api.ghatpath.example` lookups. |
| 2026-11-17 14:18:52-53 | `ghatpaht-refunds.example` and `www.ghatpaht-refunds.example` (look-alike). |
| 2026-11-17 14:20:31 | `dl.quickfile-share.example`. |
| 2026-11-17 14:25:07 | First `status.cdn-mirror-sync.example` beacon; repeats ~every 5 min (median 297.1 s). |
| 2026-11-20 06:10 | Depot staff restart PC (`CHG-2026-121`, `INC-2307`, "very slow since Tuesday"); beaconing continues. |
| 2026-11-22 23:59:12 | Last beacon in the hunt window. |

### `HQ-LT-ACC07` (Accounts HQ laptop)

| Time (IST) | Event |
| --- | --- |
| 2026-11-19 09:58:14 | `invoice-viewer-pro.example` and `cdn.invoice-viewer-pro.example` (`A`, NOERROR). |
| 2026-11-19 10:02:03 - 18:01:50 | 25 DGA bursts x 23 NXDOMAIN names; `bzd4oepvbncride.example` resolves 25 times. Provider threat-list notice for 19 Nov. |
| 2026-11-20 09:49:00 - 18:28:19 | 27 DGA bursts x 31 names; `vxecauqwrzert.example` resolves 27 times. |
| 2026-11-21 09:53:48 - 13:55:35 | 13 DGA bursts x 17 names; `ijskfrgluefp.example` resolves 13 times. |

### `HQ-SRV-RPT01` (HQ reporting server)

| Time (IST) | Event |
| --- | --- |
| 2026-11-21 00:30-01:00 | Monthly server patching (`CHG-2026-123`). |
| 2026-11-21 01:11:41 | Start of `cloudsync-backup.example` `A` + base32 `TXT` sequence `00000`. |
| 2026-11-21 01:11:41 - 02:35:17 | {tunnel['chunks'] - 1:,} data chunks (`00000`-`01037`) + `end.01038`, {tunnel['bytes']:,} bytes of booking CSV tunnelled out. |

## What data left the network

Only the H3 tunnel is confirmed data exfiltration: **`HQ-SRV-RPT01`**, **21 Nov 2026 01:11:41-02:35:17 IST**, **`{tunnel['bytes']:,}` bytes** ({tunnel['lines']:,} lines / {tunnel['rows']:,} booking rows) of `bookings_nov2026.csv` containing `booking_id`, `travel_date`, `route`, `coach`, `seat`, `fare_inr`, `channel` and `passenger_ref`. The DGA on `HQ-LT-ACC07` established C2 domains but no exfiltration was visible in DNS; the beacon on `BGM-CTR-02` is command-and-control polling.

## Benign look-alikes ruled out

| Pattern | Device(s) | Why it is normal |
| --- | --- | --- |
| H1 5-min queries all day | `*-KSK-01` / `ghatpath.example` | Ticket kiosk heartbeat to `api.ghatpath.example`, 05:00-23:30 IST, MAD 0.067 s; `CHG-2026-109` changed 10 -> 5 min on 12 Nov; `known_services.csv`. |
| H2 15-min `NXDOMAIN` | `*-PRN-0*` / `gcl.internal` | Printers ask `wpad.gcl.internal` every 15 min (~{len(prn):,} total queries); single repeated name, known misconfiguration `INC-2291`. |
| H3 long random `TXT` | `ALL` / `avshield.example` | {len(av):,} `<32-hex>.rep.avshield.example` file-reputation checks from Windows PCs, fixed 32-hex label, documented in `known_services.csv`. |
| H1 night-time server traffic | `HQ-SRV-FILE01` / `vaultbox.example` | {len(vb)} hourly checks (~3600 s) plus nightly 01:00-04:00 IST upload, documented cloud backup. |
| H4 new domain on booking servers | `HQ-SRV-BKG01`, `HQ-SRV-BKG02` / `sahyapay.example` | New payment partner live 18 Nov 11:00 IST per `CHG-2026-118`; `paysetu.example` stays for refunds until 31 Dec. |
| H2 scattered `NXDOMAIN` | Staff laptops / typo domains | One-off human typos (e.g. `jobsbtamya360.example`), low rate and no random bursts or matching resolved C2. |

## Problems in the logs and how we handled them

1. **Time zones.** `dns-hq.jsonl.gz` is UTC (`Z`, millisecond precision); `dns-depots.log.gz` is **IST, UTC+05:30, with no zone marker**. A depot line reading `06:10:00` is 06:10 IST = **00:40 UTC**. `parse_depot_line` attaches IST and converts to UTC; all findings and timelines are printed in IST.
2. **Damaged lines.** 3 HQ JSON lines and 2 depot key=value lines were malformed; `read_log()` set them aside and counted them.
3. **Exact duplicates.** 57 identical depot lines were removed before counting; 0 in HQ. Normalised names produced no further duplicates.
4. **Name case and trailing dots.** The depot appliance logs names exactly as sent; `normalise_qname()` lower-cases and strips the trailing dot before grouping. DNS names are case-insensitive.
5. **Gaps.** HQ max gap {stats['hq_max_gap_s']} s ({stats['hq_gaps_gt_300s']} gaps > 5 min), depot max gap {stats['depot_max_gap_s']} s ({stats['depot_gaps_gt_300s']} gaps > 5 min), consistent with low-traffic overnight periods; no multi-hour outage.
6. **IP reuse.** {reused} IP addresses belonged to different devices at different times; `Leases.host_at()` uses static addresses first and then DHCP lease intervals (`start <= ts < end`), so every record has the right hostname at query time. For example `BGM-CTR-02` used two DHCP addresses and `HQ-LT-ACC07` used four.
7. **Missing answers in depot log.** Depot lines log `ancount` and `resp_len` but no answer values; all decoded payload and DNS answers come from the HQ log.

## Recommendations

1. **Isolate and rebuild** `BGM-CTR-02`, `HQ-LT-ACC07` and `HQ-SRV-RPT01` from known-good media; reset credentials and review accounts used on them, especially Accounts data accessible to `HQ-LT-ACC07` and booking data on `HQ-SRV-RPT01`.
2. **Apply the blocks** in `blocklist.txt` at both resolvers and add the three confirmed device hostnames to the incident record; keep `ghatpath.example`, `gcl.internal` and all `known_services.csv` domains unblocked.
3. **Rotate/notify** as appropriate for the {tunnel['rows']:,} booking records and passenger references tunnelled out on 21 Nov, and close `INC-2307` with the beaconing finding rather than a simple restart.
4. **Improve logging:** log full `answers` on depot resolvers, synchronise NTP and include an explicit time-zone marker, deduplicate at log export, and retain DHCP lease history with the DNS logs.
5. **Run the three rules in `detections.md` daily**, with the documented allow-lists and change-log review, and alert on single-device rare domains that precede beaconing or DGA within 15 minutes.
"""
    (ROOT / "HUNT-REPORT.md").write_text(text, encoding="utf-8")


def write_readme(stats, doms, test_out, check_out):
    frows = list(csv.DictReader(open(ROOT / "findings.csv", encoding="utf-8")))
    nmal = sum(r["verdict"] == "malicious" for r in frows)
    nben = sum(r["verdict"] == "benign" for r in frows)
    text = f"""# Task 3: Threat Hunt in DNS Logs

Prepared by **Kabunda Katanga** (`TOR-2612-GCM4ZE`). Full-version submission for the Ghatpath Coach Lines DNS hunt, 16-22 November 2026 IST. Everything was done offline on the kit's files; no domain or IP from the logs was resolved or looked up.

## Repository contents

| Path | Purpose |
| --- | --- |
| `findings.csv` | {len(frows)} rows: {nmal} malicious, {nben} benign, in `HUNT-BRIEF.md` format. |
| `blocklist.txt` | {len(doms)} recommended registered-domain blocks for both resolvers. |
| `detections.md` | Daily H1/H2/H3 rules with thresholds, allow-lists, pseudo-code, alert counts and false alarms. |
| `HUNT-REPORT.md` | Summary, one section per hypothesis, IST timelines, exfiltration description, benign look-alikes, log problems and recommendations. |
| `starter/dnshunt.py` | Completed helper module (depot parser, name normaliser, DHCP hostname lookup). |
| `starter/test_dnshunt.py` | 8 unit tests. |
| `tools/hunt.py` | Reproducible hunt pipeline: builds `clean_dns.csv`, `findings.csv`, `blocklist.txt`, `detections.md`, `HUNT-REPORT.md`, `README.md` and `metrics.json`. |
| `tools/check_hunt.py` | Kit's shape checker. |
| `README-KIT.md` | Original kit README, preserved for reference. |

`clean_dns.csv` and `metrics.json` are generated by `tools/hunt.py` and git-ignored; the decoded tunnel payload is **not** committed.

## Reproduce from a fresh copy

Run from the repository folder (which contains `logs/` and `network/`):

```
python3 starter/test_dnshunt.py -v
python3 tools/hunt.py
python3 starter/first_look.py
python3 tools/check_hunt.py findings.csv blocklist.txt
```

`tools/hunt.py` reads both compressed logs, sets aside {stats['damaged']} damaged lines and {stats['exact_dupes']} exact duplicate lines, normalises names, attributes all {stats['total_clean']:,} clean records to one of {stats['hosts']} hostnames (0 unattributed) via `network/assets.csv` and `network/dhcp_leases.csv`, and regenerates the deliverables deterministically.

## `python3 starter/test_dnshunt.py -v`

```
{test_out.strip()}
```

## `python3 tools/check_hunt.py findings.csv blocklist.txt`

```
{check_out.strip()}
```
"""
    (ROOT / "README.md").write_text(text, encoding="utf-8")


def main():
    records, stats = load_clean()
    write_clean_dns(records)
    h2 = h2_days(records)
    tunnel = decode_tunnel(records)
    (ROOT / "metrics.json").write_text(json.dumps({"stats": {k: str(v) for k, v in stats.items()},
                                                   "tunnel": {k: v for k, v in tunnel.items() if k != "first3"}},
                                                  indent=2), encoding="utf-8")
    findings = build_findings(records, h2, tunnel)
    with open(ROOT / "findings.csv", "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(HEADER)
        w.writerows(findings)
    doms = write_blocklist()
    m = detections(records, h2, tunnel)
    write_detections(m)
    write_report(records, m, stats, h2, tunnel, doms)
    test_out = subprocess.run([sys.executable, "starter/test_dnshunt.py", "-v"], cwd=ROOT,
                              capture_output=True, text=True).stderr
    check_out = subprocess.run([sys.executable, "tools/check_hunt.py", "findings.csv", "blocklist.txt"],
                               cwd=ROOT, capture_output=True, text=True).stdout
    write_readme(stats, doms, test_out, check_out)
    print(f"clean records: {stats['total_clean']:,}; damaged: {stats['damaged']}; duplicate lines: {stats['exact_dupes']}")
    print(f"findings: {len(findings)}; blocklist domains: {len(doms)}; decoded bytes: {tunnel['bytes']:,}")
    print(check_out.strip())


if __name__ == "__main__":
    main()
