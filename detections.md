# Detection rules for Ghatpath DNS — run daily on both resolvers

All three rules were run against the full hunt week (Mon 16 Nov 00:00 to Sun 22 Nov 23:59 IST,
120,605 queries after cleaning). "Alerts" below are the counts on **this week's data**.
Python implementations of all three rules are in 'hunt/07_detections.py'; rerun them with
`python hunt/07_detections.py`.

Allow-list used by every rule (both files ship with the kit):

- 'network/known_services.csv' — the 17 domains IT already knows about
- change-log additions: `sahyapay.example` (CHG-2026-118, new payment partner live 18 Nov 11:00 IST)
- `gcl.internal` internal zone, including the known 'wpad' misconfiguration (INC-2291)

---

# R1 — Beaconing (H1): near-regular calls to an unknown domain, day and night

**Logic.** For every (device, registered domain) pair: take the queries of the week, compute the
gaps between consecutive queries, and alert when the pair (a) has >= 50 queries, (b) has a median
gap between 60 s and 3600 s, (c) has gap spread '(p90 − p10) / median =< 0.5' (regular, but with
jitter — real beacons are never perfectly regular), (d) is active in >= 3 deep-night hours
(00:00–04:59 IST, when kiosks and call-centre PCs are off), and (e) the domain is **not** on the
allow-list.

**Why these thresholds.** The kiosk heartbeat (5 min) and camvault check-in (30 min) are
allow-listed; everything else in this network that repeats at night is a server talking to a known
vendor. The deep-night condition is what separates the malware beacon from the kiosk heartbeat,
which stops at 23:30.

**Pseudo-code**

```
for (device, domain), queries in week.group_by("hostname", "reg_domain"):
    if len(queries) < 50: continue
    gaps = diffs(sorted(queries.ts))            # seconds
    med  = median(gaps)
    if not (60 <= med <= 3600): continue
    if (p90(gaps) - p10(gaps)) / med > 0.5: continue
    if len({t.hour for t in queries.ts if t.hour <= 4}) < 3: continue
    if domain in allow_list: continue
    alert(device, domain, med)
```

**Results on this week's data (hunt/07_detections.py):**

| variant | alerts | devices / domains | false alarms |
|---|---|---|---|
| deployed (with allow-list) | **1** | BGM-CTR-02 → cdn-mirror-sync.example (median gap 297 s, p10–p90 264–336 s, 24×24 h) | **0** |
| same logic, no allow-list | 12 | the above + 11 benign beacons: 7 printers polling `wpad.gcl.internal` every ~15 min (INC-2291) and 4 CCTV recorders checking in to `camvault.example` every 30 min | 11 |

The allow-list is what makes the rule usable; the deep-night condition alone still leaves 11
benign night-active beacons in this network. On clean weeks the rule should fire **0** times.

---

## R2 — Domain generation (H2): bursts of different non-existent names

**Logic.** Group NXDOMAIN answers by device and 10-minute bucket. Alert when one device produces
**≥ 10 distinct NXDOMAIN names in one bucket**. Merge alerting buckets less than 20 minutes apart
into one incident, so one burst = one alert. No allow-list needed: printers (wpad, 1 name) and
human typos (=< 2 names in any bucket on this network) never reach 10.

**Why 10.** The DGA we found runs ~23 names per wave, and the noisiest legitimate behaviour
(human typos, 137 lookups across 59 devices) never exceeds 2 distinct names in a bucket. 10 sits
far above the noise floor and far below the attack signal.

**Pseudo-code**

```
buckets = group NXDOMAIN answers by (device, floor(ts, 10 min))
hot     = [b for b in buckets if distinct_names(b) >= 10]
bursts  = merge buckets of the same device whose starts are <= 20 min apart
for burst in bursts: alert(device, burst.start, burst.end, names_in_burst)
```

**Results on this week's data:**

| metric | value |
|---|---|
| alerting 10-minute buckets | **65** — all HQ-LT-ACC07 |
| merged alerts (bursts) | **3**: Thu 19 10:00–18:00 IST, Fri 20 09:40–18:20 IST, Sat 21 09:50–13:50 IST |
| devices | HQ-LT-ACC07 only |
| false alarms | **0** |
| sanity check with looser threshold (≥ 2 names) | would add 66 buckets on 59 other devices — all human typos; the ≥ 10 threshold removes all of them |

---

## R3 — DNS tunnelling (H3): data hidden in query names

**Logic.** For every (device, registered domain) pair: alert when (a) >= 100 unique query names
under one parent domain in the week, (b) >= 50 % of them are TXT, and (c) the longest DNS label is
**≥ 40 characters**. Condition (c) is the discriminator: the only other heavy TXT user in this
network (avshield file-reputation hashes) uses fixed 32-character hex labels, while a tunnel has
to pack payload into long labels (up to 63 characters per label).

**Pseudo-code**

```
for (device, domain), queries in week.group_by("hostname", "reg_domain"):
    names = unique(queries.qname)
    if len(names) < 100: continue
    if txt_share(queries) < 0.5: continue
    if max(label_len(n) for n in names) < 40: continue
    if domain in allow_list: continue
    alert(device, domain, len(names), max_label_len)
```

**Results on this week's data:**

| variant | alerts | devices / domains | false alarms |
|---|---|---|---|
| deployed (with label-length check) | **1** | HQ-SRV-RPT01 → cloudsync-backup.example (1,041 unique names, 100 % TXT, longest label 56) | **0** |
| same logic without the label-length check | 34 | the above + 33 avshield (device, domain) pairs — all allow-listed reputation hashes | 33 |

**Tuning notes.** (1) Keep the label-length check even though the allow-list already removes
avshield: an attacker who registers a *new* reputation-looking domain would otherwise sail
through. (2) The tunnel ran only 84 minutes and still triggered on unique-name count; a daily
(and, better, hourly) cadence catches short bursts. (3) Rate alone is not enough — HQ-SRV-RPT01's
normal profile is ~200 quiet queries a day, so also alert on any device whose TXT share jumps
above 50 % for a single domain.
