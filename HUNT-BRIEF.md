# Threat hunt brief: DNS, 16 to 22 November 2026

**From:** Security lead, Ghatpath Coach Lines (fictional) · **To:** you · **Classification:** internal

## Why we are hunting

Three things happened last week:

1. The Belagavi depot said counter PC **BGM-CTR-02** had been "very slow since Tuesday". Depot staff restarted it on Friday morning (change `CHG-2026-121`). Nobody looked any further.
2. Our internet provider sent an automated notice: *one of your head-office public addresses contacted a domain on our threat list on 19 November*. That is all it said. Our head office uses one public address for all devices, so this could be any of them.
3. We have no endpoint security tool on our PCs. What we **do** have is a full week of DNS logs from both resolvers, the DHCP lease history and an up-to-date asset list.

A hunt is different from waiting for an alert. You start from a **hypothesis** about how an attacker would behave, you test it against the data, and you either confirm it with evidence or reject it with evidence. Rejected hypotheses and explained false alarms are useful results too.

## The four hypotheses

| ID | Hypothesis | What it could look like in DNS |
| --- | --- | --- |
| **H1** | **Beaconing.** A device infected with malware "calls home" at regular intervals for instructions. | One device asks for the same domain many times, spread across many hours (also at night), with gaps between queries that are almost, but not perfectly, equal. |
| **H2** | **Domain generation (DGA).** Malware tries a list of random-looking domain names until one works. | Bursts of many **different** names that do not exist (`NXDOMAIN`) from one device, the names look random, and one name in the burst resolves. |
| **H3** | **DNS tunnelling.** Data is hidden inside DNS query names to get it out of the network. | Very long, random-looking labels, many unique sub-names under one domain, unusual record types (`TXT`), lots of queries from a device that normally asks for few names. |
| **H4** | **Rare and new domains.** The first step of an attack is often a single visit to a phishing or download site. | A domain that only one device asks for during the whole week, especially a look-alike of our own name or a visit just before other strange behaviour on the same device. |

For each hypothesis, decide: **confirmed** (with the devices and domains involved) or **not found** (with what you checked). Every result must name a **device** (hostname), not just an IP address.

## Rules of engagement

- **Scope:** only the files in this kit. Work offline on your own computer.
- **Never** resolve, ping, browse, scan or look up any domain or IP address from these logs, in any tool or website. The names in this kit are fictional, but this is the habit you need for real hunts: a lookup can warn an attacker that they have been seen.
- Do not upload the logs to online services or AI chat tools.
- You **recommend** blocks and actions. You do not block or change anything yourself.
- If you decode hidden data, **describe** it (what kind of data, size, number of rows, time window). Do not publish the full decoded content. You may show at most its first three lines in your report.

## What I need back

### 1. `findings.csv`

One row per result, with this header:

```
finding_id,hypothesis,verdict,hostname,domain,first_seen_ist,last_seen_ist,query_count,key_metric,evidence
```

| Column | What to write |
| --- | --- |
| `finding_id` | `H-01`, `H-02`, … |
| `hypothesis` | `H1`, `H2`, `H3` or `H4` |
| `verdict` | `malicious`, `benign` (a pattern that looked suspicious but is explained) or `needs_follow_up` |
| `hostname` | A hostname from `network/assets.csv`. For a benign pattern seen on many devices, use a pattern such as `*-KSK-01` or `ALL`. |
| `domain` | The **registered domain** (for example `fastcdn.example`). For H2, write one row per day and put the domain that **resolved** that day. |
| `first_seen_ist`, `last_seen_ist` | `YYYY-MM-DD HH:MM:SS` in **IST** |
| `query_count` | Number of queries in the window for this host and domain, after removing exact duplicate log lines |
| `key_metric` | One measurement as `name=value`, for example `median_gap_s=300.4`, `nx_names_per_burst=23`, `bytes_decoded=74210` |
| `evidence` | One or two plain sentences |

Include **at least four `benign` rows**: patterns that look like H1, H2, H3 or H4 but are normal here, with the reason.

### 2. `blocklist.txt`

One registered domain per line that we should block at both resolvers. Lines starting with `#` are comments. Do not block anything we need.

### 3. `detections.md`

At least three detection rules, one each for H1, H2 and H3, that we could run every day. For each rule: the logic in plain words, the thresholds, the allow-list it uses, pseudo-code or Python, and **how many alerts it fires on this week's data**, on which devices, and how many of those are false alarms.

### 4. `HUNT-REPORT.md`

- A summary for me (five lines or fewer).
- One section per hypothesis: what you looked for, how, what you found, and the evidence (tables or charts).
- A timeline, in IST, for every device you believe is compromised.
- What data left the network, if any: from which device, when, how much, and what kind of data.
- The benign look-alikes you ruled out, and why.
- Problems in the logs themselves (gaps, duplicates, damaged lines, time zones) and how you handled them.
- Recommendations: what to do now, and what to log or change so the next hunt is easier.
