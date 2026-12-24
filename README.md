# Task 3: Threat Hunt in DNS Logs

> **For your certificate you only need the steps in START-HERE.md.** This file describes the full project. It is optional.

**Field:** Cyber Security · **Level:** Applied · **Time:** about 18 hours

## The situation

Ghatpath Coach Lines Pvt Ltd (fictional) runs coaches from Kolhapur with a head office and four depots. Every device on its network, from staff laptops and call-centre PCs to ticket kiosks and CCTV recorders, asks one of two DNS resolvers to turn names into addresses. Malware has to do the same. That makes DNS logs one of the best places to look for an attacker when you have no other security tools.

Last week a Belagavi depot PC became "very slow", and the company's internet provider warned that something at head office contacted a domain on a threat list. Nothing raised an alert. The security lead wants a proper **threat hunt**: four written hypotheses, tested one by one against a full week of DNS logs (Monday 16 to Sunday 22 November 2026), with every result tied to a real device and backed by evidence.

You get the raw logs, the DHCP lease history, the asset list, the list of services the company expects to see and the change log. Expect noise. Several perfectly normal things in this network look exactly like attacks at first sight, and the logs themselves have problems.

## What is in this kit

| Path | What it is |
| --- | --- |
| `HUNT-BRIEF.md` | The security lead's brief: why we hunt, the four hypotheses (H1 beaconing, H2 domain generation, H3 DNS tunnelling, H4 rare and new domains), the rules of engagement and the exact output formats. **Read this first.** |
| `LOG-FORMATS.md` | How each file is laid out, the time zone of each log, and how the data was made safe to share. |
| `logs/dns-hq.jsonl.gz` | Head-office resolver, about 82,800 lines of JSON (UTC times). Gzip-compressed; Python reads it directly. |
| `logs/dns-depots.log.gz` | Depot resolver, about 37,800 lines of `key=value` text (IST times, no zone marker). |
| `network/dhcp_leases.csv` | 346 lease intervals: which device held which IP address, and when (UTC). |
| `network/assets.csv` | All 87 devices: hostname, MAC, site, device type, user group, fixed or DHCP address, resolver. |
| `network/known_services.csv` | 17 domains the IT team knows about, with the behaviour they expect from each. |
| `network/change_log.csv` | 5 IT changes made just before and during the hunt week. |
| `starter/dnshunt.py` | Helper module: a working parser for the head-office log, entropy and domain helpers, and three functions marked **TODO** (depot parser, name normaliser, IP-to-device lookup). |
| `starter/test_dnshunt.py` | 8 tests. 4 pass at the start; 4 fail until you finish the TODOs. |
| `starter/first_look.py` | A small script that prints an overview of the head-office log. It runs as it is. |
| `templates/findings.template.csv`, `templates/blocklist.template.txt` | Starting files for two of your deliverables. |
| `tools/check_hunt.py` | Checks the **format** of your `findings.csv` and `blocklist.txt`. It does not tell you if your findings are right. |

## What you can use

- **Python 3.9 or newer.** The standard library is enough. You may also use free libraries such as pandas and matplotlib, or a Jupyter notebook.
- A text editor and a terminal. No internet access is needed for the analysis, and none is allowed for looking up anything from the logs.

## Steps

1. **Set up.** Create a public GitHub repository called `ghatpath-dns-hunt`. Copy the whole kit into it. Run `python starter/first_look.py logs/dns-hq.jsonl.gz` and `python starter/test_dnshunt.py -v` from the repository folder.
2. **Read the brief and the formats.** Read `HUNT-BRIEF.md` and `LOG-FORMATS.md`. Write down, in your notes, the time zone of every file you will use.
3. **Finish the helpers.** Complete the three TODOs in `starter/dnshunt.py` until all 8 tests pass.
4. **Build one clean table.** Load both logs into one list of records with timezone-aware times. Count and set aside damaged lines. Look for exact duplicate lines and for gaps in time. Normalise names. Add the **hostname** to every record using `Leases.host_at()`. Every record must end up with a device name, and you must be able to say how many records you dropped and why.
5. **Learn what normal looks like.** Before hunting, profile the week: queries per device type and hour, the busiest domains, `NXDOMAIN` and `TXT` volumes, and what `known_services.csv` and `change_log.csv` explain.
6. **Test H1 to H4, one at a time.** For each hypothesis, decide on a measurement (for example the gaps between queries for one device and domain, distinct `NXDOMAIN` names per device per 10 minutes, unique sub-names and name length per domain, domains seen by only one device), apply it to the whole week, and look at the top results. Confirm or dismiss each one with evidence. Write the result in `findings.csv` as you go.
7. **Go deeper on what you confirm.** For every device you believe is compromised, build a timeline in IST: what came first, what followed. If data was hidden in DNS queries, work out how it was encoded, put it back together **on your own computer**, and measure it: number of bytes, what kind of data it is and how many rows. Follow the rules in the brief about what you may show.
8. **Write `blocklist.txt` and `detections.md`.** For each detection rule, run it against the whole week and report the number of alerts, the devices and the false alarms.
9. **Write `HUNT-REPORT.md`** with the sections listed in the brief. Run `python tools/check_hunt.py findings.csv blocklist.txt` and fix every FAIL line. Paste its output and your test output into your repository `README.md`.

## Deliverables

One public GitHub repository link containing:

- `findings.csv` in the format of `HUNT-BRIEF.md`, with at least four `benign` rows.
- `blocklist.txt` — registered domains to block, one per line.
- `detections.md` — at least three detection rules (H1, H2, H3) with their alert counts on this week's data.
- `HUNT-REPORT.md` — summary, one section per hypothesis with evidence (tables or charts), device timelines in IST, what data left the network, the benign look-alikes you ruled out, problems in the logs, and recommendations.
- Your code: the finished `starter/dnshunt.py` with all 8 tests passing, and the scripts or notebook that produce every number in your report.
- `README.md` — how to run your hunt from a fresh copy, plus the pasted output of the tests and of `tools/check_hunt.py`.

## How to submit

Make the repository public and open it in a private (incognito) browser window to check that it loads. Paste the repository link into the Task 3 box on your Torodo dashboard. Do not upload files anywhere else. Do not commit the decoded hidden data as a file; describe it in the report instead.

## Acceptance criteria

Your submission is accepted when all of these are true:

1. The link opens without a login, all deliverables are present, all 8 starter tests pass, and `tools/check_hunt.py` shows 0 FAIL lines.
2. `findings.csv` names, as `malicious`, the correct device and domain for each confirmed hypothesis, with first-seen times within 2 minutes of the answer key **in IST**, and attributes each device's activity to the right hostname even where its IP address changed or was reused.
3. For the hidden data, `HUNT-REPORT.md` gives the device, the time window, the kind of data and a size within 10% of the answer key.
4. At least four benign look-alikes are dismissed with a reason taken from the data, `known_services.csv` or `change_log.csv`, and `blocklist.txt` blocks all but at most one of the malicious registered domains in the answer key, and no company or known-vendor domain.
5. `detections.md` has at least three rules (H1, H2, H3), and each one reports how many alerts it fires on this week's data and how many are false alarms.
6. The report explains the log problems you found (time zones, duplicates, gaps, damaged lines) and how you handled each one, and every number in it can be reproduced with the code in the repository.

## Before you submit, check yourself

- A depot log line says `06:10:00`. Is that IST or UTC? What is it in UTC?
- An IP address appears in your results. Which device held it **at that moment**, and did that device change during the week?
- For every pattern you called malicious: could a known service or a change from the change log explain it instead?
- For every pattern you called benign: what exactly makes it normal, and would an attacker be able to hide inside it?
- Did you remove the exact duplicate lines before counting?
- If you rerun your code on a fresh copy of the kit, do you get the same numbers as in your report?

## Rules for this task

- Work only on the files in this kit, offline. Never resolve, ping, browse, scan or look up any domain or IP address from the logs, and do not upload the logs to any online service or AI tool. The rules of engagement in `HUNT-BRIEF.md` are part of the task.
- Everything here is fictional: the company, devices, domains and addresses. The domains end in `.example` and the public addresses come from documentation ranges, so none of them lead anywhere real.

Data notice: all data is synthetic and created for Torodo.
