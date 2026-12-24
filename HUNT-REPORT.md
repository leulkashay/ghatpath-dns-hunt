# HUNT-REPORT — Ghatpath Coach Lines DNS threat hunt

**Window:** Monday 16 November 2026 00:00 IST → Sunday 22 November 2026 23:59 IST
**Scope:** the kit only, worked offline. No domain or IP from the logs was ever resolved,
browsed or looked up.
**Companion files:** `findings.csv` (16 rows), `blocklist.txt` (9 domains), `detections.md`
(3 rules), `hunt/` (every number below comes from these scripts).

## Summary (for the security lead)

- **Three devices are compromised.** `BGM-CTR-02` (Belagavi ticket counter PC) beacons to
  `status.cdn-mirror-sync.example` every ~5 minutes since Tue 17 Nov 14:25 IST — H1 confirmed.
  `HQ-LT-ACC07` (Accounts laptop) runs a domain-generation algorithm in three daily bursts,
  19–21 Nov, after a fake "invoice viewer" download — H2 confirmed. `HQ-SRV-RPT01` (reporting
  server) exfiltrated **74,165 bytes of booking data** inside DNS TXT queries on Sat 21 Nov
  01:11–02:35 IST — H3 confirmed.
- The entry point for BGM-CTR-02 was a **typosquat of our own name**,
  `ghatpaht-refunds.example` ("refund scam" page), visited 6 minutes before its beacon began
  — H4 confirmed. `invoice-viewer-pro.example` plays the same role for ACC07.
- CHG-2026-121 (the Fri 20 restart of BGM-CTR-02) did **not** fix anything: the beacon
  survived, only the device's DHCP address changed (10.23.0.42 → 10.23.0.57). CHG-2026-123
  (the Sat 21 server patch window) was followed by the exfil 11 minutes later.
- **Block 9 registered domains now** (blocklist.txt), rebuild ACC07 and BGM-CTR-02 from clean
  media, and review HQ-SRV-RPT01 — see Recommendations.

## 1. Log preparation — and the problems in the logs themselves

Both logs were parsed into one table (`hunt/00_build_table.py`), every record carrying
timezone-aware times in UTC and IST, a normalised query name, and the **hostname of the device
that held the client IP at that moment** (static assets + DHCP lease history).

| file | format | time zone of timestamps |
|---|---|---|
| `logs/dns-hq.jsonl.gz` | JSON lines, ms precision | **UTC** (`Z` suffix) |
| `logs/dns-depots.log.gz` | `key=value` text | **IST (UTC+05:30)**, no marker — old appliance |
| `network/dhcp_leases.csv` | lease intervals | **UTC** (columns `*_utc`) |
| `network/change_log.csv` | change records | **IST** (`when_ist`) |
| `network/assets.csv`, `network/known_services.csv` | reference tables | no timestamps |

Hunt window in UTC: 2026-11-15 18:30 Z → 2026-11-22 18:29:59 Z. A depot line reading
`06:10:00` is IST, i.e. **00:40:00 Z** UTC the same day. All times below are **IST**.

| cleaning step | dns-hq | dns-depots |
|---|---|---|
| lines read | 82,837 | 37,830 |
| damaged lines dropped | **3** (truncated JSON, all on 18 Nov — e.g. `{"ts":"2026-11-18T07:34:09.512Z","client":"10.10.2.33","qname":"bo`) | **2** (one line missing `rcode/ancount/resp_len`, one with empty `qtype=/qname=`) |
| exact duplicate lines dropped | 0 | **57** — all at 19 Nov 11:00:00 IST, the four kiosk heartbeats each logged twice (and half of them in UPPER CASE), 0.15 % of the log |
| records kept | 82,834 | 37,771 |
| qnames changed by normalisation (case / trailing dot) | 0 of 16,394 | **884** of 6,200 |

**Totals kept: 120,605 queries, 87 devices, 459 registered domains.** 0 records outside the
hunt window; **0 records could not be mapped to a hostname**. dns-hq covers 16 Nov 00:00:07.630
IST to 22 Nov 23:59:48.586 IST and dns-depots 00:00:11.000 to 23:59:12.012 — both cover the
full window. Longest silent stretch: 25.7 min on dns-hq (20 Nov 01:59), 7.1 min on dns-depots
— no missing hours, but resolvers that silently drop lines cannot be detected from the logs
alone (see Recommendations).

The depot appliance logs **no answers** (`ancount` only) and **no SERVFAIL detail**; the HQ
resolver logs full answers. Case differences (`API.GHATPATH.EXAMPLE`) and trailing dots were
normalised before any counting, and the 57 duplicated lines were removed **before** every count
in this report.

## 2. What normal looks like (the profile)

`hunt/01_profile.py` (output: `hunt/output/profile.md`). Headlines:

- **Rhythm by device type (IST):** call-centre PCs 06–23 h (peak 10–17 h); staff laptops
  09–19 h only; ticket counter PCs all day; kiosks 05–23:30 h; printers, CCTV recorders and
  servers round the clock. Figure: `hunt/output/figs/fig_week_profile.png`.
- **Top domains are all known services:** `ghatpath.example` 24,650; `gcl.internal` 21,992;
  `fastcdn.example` 17,479; `avshield.example` 10,326; `officecloud.example` 8,642.
  95,004 queries (78.8 %) go to the 17 known domains; 25,601 to others — almost all of it one
  shared set of 145 personal-browsing domains (news, shopping, jobs: `jobsbatmya360.example`
  4,232 queries from 66 devices, 3 names each: `www.`, image host, CDN) plus 297 domains seen
  from exactly one device.
- **NXDOMAIN: 6,473 (5.4 %)** — 4,698 are `wpad.gcl.internal` from the 7 printers (known
  misconfiguration, INC-2291), 1,638 from HQ-LT-ACC07 (see H2), 137 are one-off human typos
  across 59 devices.
- **TXT: 10,058** — 8,996 avshield file-reputation hashes (expected), 1,062 to
  `cloudsync-backup.example` from HQ-SRV-RPT01 alone (see H3).
- **Regular services measured** (median gap): kiosk heartbeat `api.ghatpath.example` 300.0 s
  but only 05:00–23:30 (CHG-2026-109 moved it from 10 to 5 min on 12 Nov); camvault check-in
  1,798 s every 30 min from all 4 NVRs; vaultbox hourly check + nightly upload 01:00–04:00 on
  FILE01; printers' wpad every 15 min; avshield reputation lookups a few per hour per PC.
- **Change log cross-check:** CHG-2026-118 explains `sahyapay.example` (first query 18 Nov
  11:20 IST, 20 min after go-live, only the two booking servers); CHG-2026-109 explains the
  5-minute kiosk heartbeat; CHG-2026-119 explains why ACC01–03 are quiet — and why **ACC07
  still runs the old image**; CHG-2026-121 and CHG-2026-123 matter below.

## 3. H1 — Beaconing: **CONFIRMED** (BGM-CTR-02)

**Method** (`hunt/02_h1_beaconing.py`): for every (device, domain) pair with ≥ 50 weekly
queries, compute the gap distribution and check for near-regular intervals, 24 h coverage and
deep-night activity; compare against the allow-listed beacons.

**Found — one pair matches, and it is not a known service:**

| device | domain | queries | median gap | p10–p90 | deep-night hours (00–04) | first seen |
|---|---|---|---|---|---|---|
| BGM-CTR-02 | `cdn-mirror-sync.example` | 1,562 | 297.1 s | 264–336 s | 5 of 5 | Tue 17 Nov 14:25:07 |

- One single name, `status.cdn-mirror-sync.example`, A records, always NOERROR, from 17 Nov
  14:25 IST to 22 Nov 23:59 IST — 116 queries on Tuesday evening and ~289 every day after,
  including 639 queries between 21:00 and 07:00 IST. No other device queries it all week.
- The gaps jitter (264–336 s, never perfectly equal) — exactly the "almost, but not perfectly,
  equal" signature in the brief. Figure: `hunt/output/figs/fig_h1_beacon_gaps.png`.
- It started ~6 minutes after the device visited `ghatpaht-refunds.example` (see H4) and
  **survived the 20 Nov restart (CHG-2026-121)**: last query on 10.23.0.42 at 06:05:10, first
  on 10.23.0.57 at 06:15:55 — the 645 s restart is the only gap > 400 s all week.
- Not explained by anything known: the domain is not in `known_services.csv`, and no change
  covers it. The known near-regular beacons (kiosks 300 s, camvault 1,798 s, vaultbox hourly,
  printers 900 s) all run to allow-listed domains and stay inside their documented hours.

**Benign look-alikes ruled out** (also `findings.csv` H-10…H-14): kiosk heartbeat, camvault
check-in, wpad NXDOMAIN, avshield TXT, fastcdn hex names — each matches its
`known_services.csv` entry in domain, cadence and hours; none runs 24×7 to an unknown domain.

## 4. H2 — Domain generation: **CONFIRMED** (HQ-LT-ACC07)

**Method** (`hunt/03_h2_dga.py`): distinct NXDOMAIN names per device per 10-minute bucket;
bursts = buckets with ≥ 10 distinct names; per burst day, find the family member that RESOLVED.

**Found — one device, three daily bursts, one live C2 per day:**

| day (IST) | burst window | distinct names | NXDOMAIN | queries/name | domain that resolved |
|---|---|---|---|---|---|
| Thu 19 | 10:02:03 – 18:01:50 | 23 | 575 | 25 | **`bzd4oepvbncride.example`** |
| Fri 20 | 09:49:00 – 18:28:19 | 31 | 838 | 27 | **`vxecauqwrzert.example`** |
| Sat 21 | 09:53:48 – 13:55:35 | 16 | 221 | 13 | **`ijskfrgluefp.example`** |

- All names are single-label `.example` names, 11–16 chars, no hyphens, mean Shannon entropy
  3.33 bits/char; each name is retried ~13–27 times in waves of ~23 names every 20 minutes
  (65 alerting buckets). Only the three domains above ever resolved, each on exactly one
  device — HQ-LT-ACC07 — and each behaved like the others (queried in lock-step with the NX
  family). Figure: `hunt/output/figs/fig_h2_dga_bursts.png`.
- The bursts begin ~4 minutes after ACC07 loaded `invoice-viewer-pro.example` on Thursday
  (see H4). CHG-2026-119 re-imaged ACC01–03 with the November build but **explicitly left
  ACC07 for "next week"** — the one Accounts laptop not rebuilt is the one generating domains.
- Everything else in the NXDOMAIN volume is benign: printers' wpad (1 name), and 137 one-off
  human typos of popular sites (`hotetlools`, `gaonprotal`, `jobsbtamya360`, …) spread over 59
  devices and 7 days, never more than 2 distinct names in any 10-minute window.

## 5. H3 — DNS tunnelling: **CONFIRMED** (HQ-SRV-RPT01), data left the network

**Method** (`hunt/04_h3_tunnel.py`): per (device, domain) pair, unique-name count, TXT share
and longest label; then offline reconstruction of the stream.

**Found:** HQ-SRV-RPT01 (static 10.10.5.21, "Reporting server — nightly sales reports") made
1,063 queries in 84 minutes — 1 A + 1,062 TXT, 1,041 unique names, all NOERROR, to one domain
nothing else in the company has ever asked for: **`cloudsync-backup.example`**.

Query-name structure (unchanged apart from casing): payload labels of exactly 56 base32
characters — two per query where the DNS name-length limit allows — then a 5-digit sequence
number `00000…01038`, a tag `k7q2`, and `.t.cloudsync-backup.example`; the first TXT carries a
32-character header label (seq 00000), the last one a literal `end` marker. Concatenating all
2,119 payload labels in sequence order and base32-decoding offline yields **74,165 bytes**
(plus a 20-byte header) of UTF-8 CSV:

- content: booking records, columns
  `booking_id, travel_date, route, coach, seat, fare_inr, channel, passenger_ref`
- **1,228 data rows** (GB-2611001 … GB-2612200, travel dates 2 Nov – 23 Nov, routes KLP-BGM
  and similar), i.e. the reporting server's booking extract for late November
- time window: **Sat 21 Nov 01:11:41 → 02:35:17 IST** (≈ 887 bytes/min)
- per the brief, only the first three lines are quoted here; the decoded content is **not**
  committed to this repository:

  ```
  booking_id,travel_date,route,coach,seat,fare_inr,channel,passenger_ref
  GB-2611001,2026-11-02,KLP-BGM,GC-111002,2026-11-02 …
  ```

It is not the company backup: backups belong to `vaultbox.example` from HQ-SRV-FILE01 only
(known_services). The exfil began 11 minutes after the CHG-2026-123 patch window closed
(00:58) — patching explains the 00:30–01:00 restart noise, **not** 84 minutes of TXT queries.
Figure: `hunt/output/figs/fig_h3_tunnel_bytes.png`.

## 6. H4 — Rare and new domains: **CONFIRMED** (2 entry points), 1 follow-up each

**Method** (`hunt/05_h4_rare_domains.py`): all domains seen from exactly one device all week
(240 of them), Damerau-Levenshtein look-alikes of `ghatpath`, and the timing of each visit
relative to the device's other activity.

| domain | device | when (IST) | verdict | evidence |
|---|---|---|---|---|
| `ghatpaht-refunds.example` | BGM-CTR-02 | Tue 17 Nov 14:18:52 | **malicious** | one transposition from `ghatpath.example`; root + `www.` both resolve; page assets load; 90 s later `dl.quickfile-share.example`; 6 min later the H1 beacon starts. No other device all week. |
| `invoice-viewer-pro.example` (+ `cdn.`) | HQ-LT-ACC07 | Thu 19 Nov 09:58:14 | **malicious** | fake "invoice viewer" on an Accounts laptop; resolves; first DGA burst 3.8 min later; no other device all week. |
| `quickfile-share.example` (`dl.`) | BGM-CTR-02 | Tue 17 Nov 14:20:31 | needs_follow_up | single query between the look-alike and the beacon — likely the dropper; check the PC's downloads, AV and proxy records. |
| `filmdeals.example` | HQ-LT-ACC07 | Mon 16 Nov 14:00:28 | needs_follow_up | single visit that resolves, nothing follows for 3 days; keep on the watchlist. |

**Benign rare-domain patterns ruled out:** `sahyapay.example` (744 queries, only the two
booking servers, first seen 20 minutes after CHG-2026-118 announced the new payment partner)
and the browsing-noise typosquats that are NXDOMAIN one-offs from users' fat fingers.

## 7. Timelines of the compromised devices (IST)

### BGM-CTR-02 — Belagavi ticket counter PC (DHCP: 10.23.0.42 → 10.23.0.57)

| when | what |
|---|---|
| Mon 16 – Tue 17 | normal counter traffic (book./api.ghatpath, avshield, browsing noise) |
| Tue 17 14:18:52 | visits `ghatpaht-refunds.example` + `www.` (typosquat "refund" page, resolves) |
| Tue 17 14:20:31 | `dl.quickfile-share.example` — likely dropper download |
| Tue 17 14:25:07 | **beacon to `status.cdn-mirror-sync.example` begins** (10.23.0.42) |
| Wed 18 → Thu 19 | beacon every ~5 min around the clock; "very slow since Tuesday" reported |
| Fri 20 06:05–06:15 | last query on 10.23.0.42; lease ends 06:09:40; staff restart (CHG-2026-121, INC-2307) |
| Fri 20 06:13:55 | new DHCP lease **10.23.0.57** — first beacon query from it at 06:15:55 |
| Fri 20 → Sun 22 | beacon continues uninterrupted on the new IP (~289/day), also all night |

Note: after the restart the old IP 10.23.0.42 was **reused by BGM-OFF-01** (20 Nov 08:52 and
21 Nov 09:13 IST lease windows). Any IP-based count would now credit the beacon to the office
PC; the lease-aware attribution in this hunt does not.

### HQ-LT-ACC07 — Accounts staff laptop (DHCP, new lease each day)

| when | what |
|---|---|
| Mon 16 (lease 10.10.1.189) | normal office day; 14:00:28 single visit to `filmdeals.example` (follow-up) |
| Wed 18 (10.10.1.189) | normal; CHG-2026-119 re-images ACC01–03 but not ACC07 |
| Thu 19 (10.10.1.37) | 09:58:14 `invoice-viewer-pro.example` + `cdn.` load; **10:02:03 first DGA burst** (575 NX, C2 `bzd4oepvbncride.example`) until 18:01 |
| Fri 20 (10.10.1.112) | **second burst** 09:49–18:28 (838 NX, C2 `vxecauqwrzert.example`) |
| Sat 21 (10.10.1.64) | **third burst** 09:53–13:55 (221 NX, C2 `ijskfrgluefp.example`); last activity 13:56, then silent (weekend) |

### HQ-SRV-RPT01 — Reporting server (static 10.10.5.21)

| when | what |
|---|---|
| Mon 16 – Fri 20 | quiet, expected profile: `gcl.internal`, `timesource`, `osupdates`, `ghatpath` (~200/day) |
| Sat 21 00:30–00:58 | CHG-2026-123 patch window: servers patched and restarted |
| Sat 21 **01:11:41** | A lookup of `cloudsync-backup.example` (C2 discovery) |
| Sat 21 01:12:03 | first TXT chunk (header + seq 00000) |
| Sat 21 01:12 → 02:35 | 1,062 TXT queries carrying 2,119 payload labels in sequence order (header seq 00000, data 00001–01038, `end` marker), ~887 bytes/min |
| Sat 21 **02:35:17** | `end.01038.k7q2.t.` marker — **74,165 bytes of booking CSV gone** |
| Sat 21 → Sun 22 | back to the quiet normal profile |

## 8. What data left the network

- **What:** booking records — booking id, travel date, route, coach, seat, fare in rupees,
  sales channel, passenger reference; **74,165 bytes, 1,228 rows** (one truncated final row),
  travel dates 2–23 Nov 2026.
- **From:** HQ-SRV-RPT01 (10.10.5.21), the reporting server that produces nightly sales
  reports — it holds exactly this extract.
- **How:** DNS TXT tunnelling to `cloudsync-backup.example`: 56-char base32 payload labels,
  sequence numbers 00000–01038, session tag `k7q2`, `end` marker; every query NOERROR.
- **When:** Sat 21 Nov 2026, 01:11:41–02:35:17 IST, i.e. 11 minutes after the patch-window
  restart, when after-hours server traffic attracts the least attention.
- **Hidden in DNS, not carried by it:** the resolvers answered every query normally; only the
  *queries* carried the payload, which is why nothing but DNS analysis sees it.

## 9. Benign look-alikes ruled out (summary)

| pattern | looked like | why it is normal |
|---|---|---|
| kiosk heartbeat 5 min (6,216 queries) | H1 beacon | `api.ghatpath.example` is ours; runs only 05:00–23:30 (CHG-2026-109) — beacon runs 24×7 to an unknown name |
| camvault check-in 30 min (1,456) | H1 beacon | all 4 NVRs, `camvault.example`, matches known_services |
| wpad NXDOMAIN every 15 min (4,698) | H2 NX storm | 1 repeating name from 7 printers, INC-2291 — never ≥ 10 names/bucket |
| fastcdn `<8-hex>.img.` names (11,180 unique) | H2 random names | all resolve, 66 devices, office hours, documented CDN behaviour |
| avshield TXT hashes (8,996) | H3 tunnel | 32-char hex labels (max 32), few per hour per PC, no chunking/sequence markers |
| `sahyapay.example` (744, 2 devices) | H4 rare domain | CHG-2026-118, live 18 Nov 11:00, first query 11:20, booking servers only |
| 137 one-off typos on 59 devices | H2 bursts | ≤ 2 distinct NX names per 10-min window anywhere outside ACC07 |

## 10. Recommendations

**Now (this week)**

1. Block the 9 domains in `blocklist.txt` at both resolvers; keep the three resolved DGA C2
   domains and the beacon/exfil pair at the top of the list.
2. Rebuild **BGM-CTR-02** and **HQ-LT-ACC07** from clean media (ACC07 was skipped by
   CHG-2026-119 — do it now); reset ACC07's accounts credentials and MFA tokens; scan the
   Belagavi and Accounts file shares for the droppers (`quickfile-share`,
   `invoice-viewer-pro`).
3. Treat **HQ-SRV-RPT01** as compromised: isolate, review the 21 Nov 01:00–03:00 window
   (server logs, auth logs, scheduled tasks), rotate any credentials it holds, and find what
   produced the "cloudsync-backup" job. The exfil means customer PII (passenger references)
   left the company — assess notification duties.
4. Close INC-2307 properly: the restart did not remove the malware; image the disk before
   wiping so the beacon binary can be sampled.

**Next 30 days**

5. Deploy the three rules in `detections.md` (H1/H2/H3) as daily jobs on both resolvers; on a
   clean week they fire 0 alerts with the given allow-list.
6. Fix the wpad misconfiguration (INC-2291) — it alone produces 73 % of all NXDOMAIN answers
   and buries real NX signals.
7. Allow-list governance: add `sahyapay.example` to `known_services.csv`; require every
   change that introduces a new external domain to update the list (CHG-2026-118 did not,
   which is why it took a hunt to explain).

**Logging changes for the next hunt**

8. Make the depot appliance stamp times with a zone (or move to UTC) and log answer data like
   dns-hq does; today its clocks are only correct because someone knows it is IST.
9. Log the client **hostname/MAC** at the resolver, or centralise DHCP history with the DNS
   logs; attribution currently depends on lease intervals being kept for a full week after.
10. Monitor the reporting server for scheduled jobs doing TXT lookups; servers that never
    browse should not resolve random new domains at all.

## 11. Self-check (brief's checklist, answered)

1. **Depot `06:10:00`** is IST (appliance local time, no marker) = **00:40:00 Z** UTC same day.
   Every depot timestamp in this report was converted with UTC+05:30.
2. **Every IP in the results** was resolved to a device with `Leases.host_at()` at query time:
   BGM-CTR-02 held 10.23.0.42 until 20 Nov 06:09:40 and 10.23.0.57 from 06:13:55 (and the old
   IP was reused by BGM-OFF-01 afterwards); ACC07 held a different 10.10.1.x lease each day
   (.189, .37, .112, .64); HQ-SRV-RPT01 is static. Yes — devices changed address during the
   week, and the beacon gap across the restart proves the attribution.
3. **Known-service / change-log explanations checked for every malicious finding:** the beacon
   domain, the tunnel domain, both entry-point domains and the three C2 domains are in no
   known-service row and no change record; sahyapay is the one look-alike that IS explained
   (CHG-2026-118) and is therefore benign, not blocked. CHG-2026-123 explains the restart
   noise around 01:00, not 84 minutes of TXT tunnelling.
4. **Benign patterns and hiding places:** an attacker could ride inside the browsing-noise set
   (only if they keep ≤ 2 distinct NX names per 10 min — the DGA rule still catches bursts),
   inside avshield TXT volume (only with labels < 40 chars and a slower rate — the R3 label
   check plus per-device rate watch), or inside the kiosk heartbeat cadence (only by using our
   own domain name, which the allow-list model would catch the moment a new `*.ghatpath`
   subdomain appears from a non-kiosk device). These residual risks are called out in
   detections.md.
5. **Exact duplicate lines** (57 in the depot log) were removed before every count; on the
   affected 19 Nov 11:00 kiosk queries the dedup changes counts by 0.15 %.
6. **Rerun reproducibility:** every number in this report comes from the scripts in `hunt/`,
   which are deterministic (no randomness, no network). A fresh-copy rerun order is in
   `README.md`, and the test/checker outputs pasted there were produced by exactly that run.
