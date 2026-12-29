# Task 3: Threat Hunt in DNS Logs

Prepared by **Kabunda Katanga** (Intern ID `TOR-2612-GCM4ZE`) for the Security Lead, Ghatpath Coach Lines (fictional). Hunt window: **16-22 November 2026 IST**. All work was offline on the kit's files; no domain or IP was resolved or looked up.

## Summary

- **H1 confirmed:** `BGM-CTR-02` beaconed to `cdn-mirror-sync.example` 1,562 times (median 297.1 s, all 24 IST hours) from 17 Nov 14:25 IST; the Belagavi "slow PC" is infected.
- **H2 confirmed:** `HQ-LT-ACC07` ran DGA bursts on 19, 20 and 21 Nov (65 bursts, 1,633 random `NXDOMAIN` queries), resolving `bzd4oepvbncride.example`, `vxecauqwrzert.example` and `ijskfrgluefp.example`; this explains the provider's 19 Nov notice.
- **H3 confirmed:** `HQ-SRV-RPT01` tunnelled **72,610 bytes** of November booking CSV out via 1,038 base32 `TXT` queries to `cloudsync-backup.example` on 21 Nov 01:11-02:35 IST.
- **H4 confirmed:** `ghatpaht-refunds.example` + `dl.quickfile-share.example` on `BGM-CTR-02` preceded its beacon; `invoice-viewer-pro.example` on `HQ-LT-ACC07` preceded its DGA.
- Six benign look-alikes were ruled out (kiosk heartbeats, printer WPAD, AV hash TXT, vaultbox backup, SahyaPay, staff typos); eight registered domains are recommended for blocking.

## Data and method

Both resolver logs were parsed, exact duplicate lines removed, names normalised to lower case without trailing dots, and every query attributed to a hostname using `network/assets.csv` for static IPs and `network/dhcp_leases.csv` intervals for DHCP. See `tools/hunt.py`, which regenerates `clean_dns.csv`, `findings.csv`, `blocklist.txt`, `detections.md`, `HUNT-REPORT.md` and `README.md`.

| Measure | Value |
| --- | ---: |
| Lines read (HQ JSONL / depot log) | 82,837 / 37,830 |
| Parsed records before de-duplication | 120,662 |
| Damaged lines set aside (HQ / depot) | 3 / 2 |
| Exact duplicate lines removed (HQ / depot) | 0 / 57 |
| Clean records retained | 120,605 |
| Records without a hostname | 0 |
| Distinct hostnames | 87 |
| IP addresses reused by more than one hostname | 11 |
| IST coverage | 2026-11-16 00:00:07 to 2026-11-22 23:59:48 |

## H1 - Beaconing: CONFIRMED (`BGM-CTR-02`)

**What we looked for.** One device asking the same registered domain many times, across many hours including night, with almost-equal but imperfect gaps.

**How.** Grouped clean records by `(hostname, registered_domain)`, computed distinct-query gap median, MAD/median, distinct IST hours/days and night fraction, then compared with `known_services.csv` and `change_log.csv`.

**What we found.** `status.cdn-mirror-sync.example` (`A`, `NOERROR`, 1,562 queries) from `BGM-CTR-02`, starting 17 Nov 14:25:07 IST — 7 minutes after the `ghatpaht-refunds.example` look-alike visit and 4 minutes after `dl.quickfile-share.example`. Queries continued day and night (438 queries in 00:00-05:59 or 23:00-23:59 IST) across all 24 hours and 6 days. Median gap 297.1 s, MAD 22.1 s (MAD/median 0.074). The Belagavi supervisor restarted the PC at 06:10 IST on 20 Nov (`CHG-2026-121`, ticket `INC-2307`), but beaconing continued until the end of the log. `BGM-CTR-02` held `10.23.0.42` and `10.23.0.57` at different times; DHCP lease intervals attribute both periods to `BGM-CTR-02`.

| Pattern | Device | Domain | Queries | Median gap | MAD/median | IST hours | Night queries | Verdict |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | --- |
| Beacon | `BGM-CTR-02` | `cdn-mirror-sync.example` | 1,562 | 297.1 s | 0.074 | 24 | 438 | malicious |
| Kiosk heartbeat | `*-KSK-01` | `ghatpath.example` | 6,216 | 300.0 s | 0.000 | 19 | 504 | benign |
| Backup check | `HQ-SRV-FILE01` | `vaultbox.example` | 574 | 3600.0 s | ~0.000 | 24 | nightly 01:00-04:00 | benign |

## H2 - Domain generation (DGA): CONFIRMED (`HQ-LT-ACC07`)

**What we looked for.** Bursts of many different `NXDOMAIN` names from one device, with one name in the burst resolving.

**How.** For each `(hostname, IST date)`, split `NXDOMAIN` queries (excluding `gcl.internal`) into bursts with at most 10 s between queries and counted distinct names per burst; checked same-day high-entropy `NOERROR` domains.

**What we found.** `HQ-LT-ACC07` produced 65 bursts of 23, 31 or 17 distinct random-looking `NXDOMAIN` names on 19, 20 and 21 Nov (1,633 failures total), roughly every 20 minutes during working hours. Each day one high-entropy name resolved while the rest failed. On 19 Nov, `invoice-viewer-pro.example` was queried at 09:58:14 IST, 4 minutes before the first burst at 10:02:03 IST — matching the provider notice that a head-office public address contacted a threat-listed domain on 19 Nov. `HQ-LT-ACC07` used four DHCP addresses during the week (`10.10.1.189`, `10.10.1.37`, `10.10.1.112`, `10.10.1.64`); lease history attributes all DGA activity to the same hostname. Staff typo-squat `NXDOMAIN` queries (e.g. `jobsbtamya360.example`) are single human typos, never bursts.

| IST date | Bursts | NX names/burst | Distinct NX | NX queries | Resolved-domain window (IST) | Resolved domain (queries) | Burst gap |
| --- | ---: | ---: | ---: | ---: | --- | --- | ---: |
| 2026-11-19 | 25 | 23 | 23 | 575 | 2026-11-19 10:02:06 - 2026-11-19 18:01:50 | `bzd4oepvbncride.example` (25) | 1200 s |
| 2026-11-20 | 27 | 31 | 31 | 837 | 2026-11-20 09:49:04 - 2026-11-20 18:28:19 | `vxecauqwrzert.example` (27) | 1197 s |
| 2026-11-21 | 13 | 17 | 17 | 221 | 2026-11-21 09:53:50 - 2026-11-21 13:55:35 | `ijskfrgluefp.example` (13) | 1211 s |

## H3 - DNS tunnelling: CONFIRMED (`HQ-SRV-RPT01`)

**What we looked for.** Very long random-looking labels, many unique sub-names under one domain, unusual `TXT` records and high query volume from a device that normally asks for few names.

**How.** Counted `TXT` queries, unique qnames and median first-label length per `(hostname, registered_domain)`, then reconstructed the encoded session offline from the query names only.

**What we found.** On 21 Nov, after the `CHG-2026-123` server patch window (00:30-01:00 IST), `HQ-SRV-FILE01`'s neighbour `HQ-SRV-RPT01` (`10.10.5.21`, static) sent 1 `A` query and **1,062 `TXT` queries** to `cloudsync-backup.example` between **01:11:41 and 02:35:17 IST**. Names followed `<base32-chunks>.<5-digit-sequence>.k7q2.t.cloudsync-backup.example`, sequences `00000` to `01037`, with `end.01038.k7q2.t.cloudsync-backup.example` as the terminator. The payload was lowercase base32 (a-z, 2-7) split into 32-char first chunks and 112-char subsequent chunks. Reassembled in sequence and base32-decoded on this computer, it produced **72,610 bytes**, **1,200 lines** (a header plus 1,199 rows) of a November 2026 booking CSV with columns `booking_id, travel_date, route, coach, seat, fare_inr, channel, passenger_ref` — booking and passenger-reference data plus fares. Only the first three lines are shown here; the decoded file is **not** committed to the repository.

```
bookings_nov2026.csvbooking_id,travel_date,route,coach,seat,fare_inr,channel,passenger_ref
GB-2611001,2026-11-02,KLP-BGM,GC-120,L6,990,callcentre,P-348759
GB-2611002,2026-11-09,KLP-BOM,GC-111,U2,799,web,P-142804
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
| 2026-11-21 01:11:41 - 02:35:17 | 1,038 data chunks (`00000`-`01037`) + `end.01038`, 72,610 bytes of booking CSV tunnelled out. |

## What data left the network

Only the H3 tunnel is confirmed data exfiltration: **`HQ-SRV-RPT01`**, **21 Nov 2026 01:11:41-02:35:17 IST**, **`72,610` bytes** (1,200 lines / 1,199 booking rows) of `bookings_nov2026.csv` containing `booking_id`, `travel_date`, `route`, `coach`, `seat`, `fare_inr`, `channel` and `passenger_ref`. The DGA on `HQ-LT-ACC07` established C2 domains but no exfiltration was visible in DNS; the beacon on `BGM-CTR-02` is command-and-control polling.

## Benign look-alikes ruled out

| Pattern | Device(s) | Why it is normal |
| --- | --- | --- |
| H1 5-min queries all day | `*-KSK-01` / `ghatpath.example` | Ticket kiosk heartbeat to `api.ghatpath.example`, 05:00-23:30 IST, MAD 0.067 s; `CHG-2026-109` changed 10 -> 5 min on 12 Nov; `known_services.csv`. |
| H2 15-min `NXDOMAIN` | `*-PRN-0*` / `gcl.internal` | Printers ask `wpad.gcl.internal` every 15 min (~4,698 total queries); single repeated name, known misconfiguration `INC-2291`. |
| H3 long random `TXT` | `ALL` / `avshield.example` | 8,996 `<32-hex>.rep.avshield.example` file-reputation checks from Windows PCs, fixed 32-hex label, documented in `known_services.csv`. |
| H1 night-time server traffic | `HQ-SRV-FILE01` / `vaultbox.example` | 574 hourly checks (~3600 s) plus nightly 01:00-04:00 IST upload, documented cloud backup. |
| H4 new domain on booking servers | `HQ-SRV-BKG01`, `HQ-SRV-BKG02` / `sahyapay.example` | New payment partner live 18 Nov 11:00 IST per `CHG-2026-118`; `paysetu.example` stays for refunds until 31 Dec. |
| H2 scattered `NXDOMAIN` | Staff laptops / typo domains | One-off human typos (e.g. `jobsbtamya360.example`), low rate and no random bursts or matching resolved C2. |

## Problems in the logs and how we handled them

1. **Time zones.** `dns-hq.jsonl.gz` is UTC (`Z`, millisecond precision); `dns-depots.log.gz` is **IST, UTC+05:30, with no zone marker**. A depot line reading `06:10:00` is 06:10 IST = **00:40 UTC**. `parse_depot_line` attaches IST and converts to UTC; all findings and timelines are printed in IST.
2. **Damaged lines.** 3 HQ JSON lines and 2 depot key=value lines were malformed; `read_log()` set them aside and counted them.
3. **Exact duplicates.** 57 identical depot lines were removed before counting; 0 in HQ. Normalised names produced no further duplicates.
4. **Name case and trailing dots.** The depot appliance logs names exactly as sent; `normalise_qname()` lower-cases and strips the trailing dot before grouping. DNS names are case-insensitive.
5. **Gaps.** HQ max gap 1541.4 s (31 gaps > 5 min), depot max gap 426.4 s (24 gaps > 5 min), consistent with low-traffic overnight periods; no multi-hour outage.
6. **IP reuse.** 11 IP addresses belonged to different devices at different times; `Leases.host_at()` uses static addresses first and then DHCP lease intervals (`start <= ts < end`), so every record has the right hostname at query time. For example `BGM-CTR-02` used two DHCP addresses and `HQ-LT-ACC07` used four.
7. **Missing answers in depot log.** Depot lines log `ancount` and `resp_len` but no answer values; all decoded payload and DNS answers come from the HQ log.

## Recommendations

1. **Isolate and rebuild** `BGM-CTR-02`, `HQ-LT-ACC07` and `HQ-SRV-RPT01` from known-good media; reset credentials and review accounts used on them, especially Accounts data accessible to `HQ-LT-ACC07` and booking data on `HQ-SRV-RPT01`.
2. **Apply the blocks** in `blocklist.txt` at both resolvers and add the three confirmed device hostnames to the incident record; keep `ghatpath.example`, `gcl.internal` and all `known_services.csv` domains unblocked.
3. **Rotate/notify** as appropriate for the 1,199 booking records and passenger references tunnelled out on 21 Nov, and close `INC-2307` with the beaconing finding rather than a simple restart.
4. **Improve logging:** log full `answers` on depot resolvers, synchronise NTP and include an explicit time-zone marker, deduplicate at log export, and retain DHCP lease history with the DNS logs.
5. **Run the three rules in `detections.md` daily**, with the documented allow-lists and change-log review, and alert on single-device rare domains that precede beaconing or DGA within 15 minutes.
