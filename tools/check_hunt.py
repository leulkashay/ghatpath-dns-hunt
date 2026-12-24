#!/usr/bin/env python3
"""Shape checker for your hunt outputs (Cyber Security Task 3).

Usage (from your repository folder, with the kit's logs/ and network/ folders in it):
    python tools/check_hunt.py findings.csv blocklist.txt

Checks findings.csv against the format in HUNT-BRIEF.md and blocklist.txt
for obvious problems. It does NOT tell you whether your findings are right.
Standard library only. Prints one PASS or FAIL line per check.
"""
from __future__ import annotations

import csv
import fnmatch
import gzip
import re
import sys
from datetime import datetime
from pathlib import Path

HEADER = ["finding_id", "hypothesis", "verdict", "hostname", "domain", "first_seen_ist", "last_seen_ist",
          "query_count", "key_metric", "evidence"]
VERDICTS = {"malicious", "benign", "needs_follow_up"}
WIN_S, WIN_E = datetime(2026, 11, 16, 0, 0, 0), datetime(2026, 11, 22, 23, 59, 59)


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__)
        return 2
    root = Path.cwd()
    fpath, bpath = Path(sys.argv[1]), Path(sys.argv[2])
    for p in (fpath, bpath, root / "network" / "assets.csv", root / "network" / "known_services.csv",
              root / "logs" / "dns-hq.jsonl.gz", root / "logs" / "dns-depots.log.gz"):
        if not p.exists():
            print(f"FAIL  not found: {p}  (run this from the folder that holds logs/ and network/)")
            return 1
    hosts = [r["hostname"] for r in csv.DictReader(open(root / "network" / "assets.csv", encoding="utf-8"))]
    known = {r["domain"] for r in csv.DictReader(open(root / "network" / "known_services.csv", encoding="utf-8"))}
    res: list[tuple[bool, str]] = []

    text = fpath.read_bytes().decode("utf-8-sig", errors="replace")
    rows = list(csv.reader(text.splitlines()))
    header = [h.strip() for h in rows[0]] if rows else []
    res.append((header == HEADER, "findings.csv header is exactly: " + ",".join(HEADER)))
    if header != HEADER:
        print("FAIL  findings.csv header is exactly: " + ",".join(HEADER))
        print("      yours: " + ",".join(header))
        return 1
    data = [dict(zip(HEADER, [c.strip() for c in r])) for r in rows[1:] if any(c.strip() for c in r)]
    res.append((all(len(r) == 10 for r in rows[1:] if any(c.strip() for c in r)), "every row has 10 columns"))
    ids = [r["finding_id"] for r in data]
    res.append((all(re.fullmatch(r"H-\d{2}", i) for i in ids) and len(ids) == len(set(ids)),
                "finding_id values look like H-01 and are unique"))
    res.append((all(r["hypothesis"] in {"H1", "H2", "H3", "H4"} for r in data), "hypothesis is H1, H2, H3 or H4"))
    res.append(({"H1", "H2", "H3", "H4"} <= {r["hypothesis"] for r in data}, "every hypothesis has at least one row"))
    res.append((all(r["verdict"] in VERDICTS for r in data), "verdict is malicious, benign or needs_follow_up"))
    nben = sum(r["verdict"] == "benign" for r in data)
    res.append((nben >= 4, f"at least four benign rows (you have {nben})"))
    bad_host = [r["finding_id"] for r in data
                if not (r["hostname"] == "ALL" or any(fnmatch.fnmatch(h, r["hostname"]) for h in hosts))]
    res.append((not bad_host, "every hostname is in assets.csv (or a pattern/ALL that matches one)"
                + (f" (bad: {bad_host[:5]})" if bad_host else "")))
    bad_dom = [r["finding_id"] for r in data if not re.fullmatch(r"[a-z0-9-]+\.(example|internal)", r["domain"])]
    res.append((not bad_dom, "domain is a registered domain such as fastcdn.example"
                + (f" (bad: {bad_dom[:5]})" if bad_dom else "")))
    bad_t = []
    for r in data:
        try:
            a = datetime.strptime(r["first_seen_ist"], "%Y-%m-%d %H:%M:%S")
            b = datetime.strptime(r["last_seen_ist"], "%Y-%m-%d %H:%M:%S")
            if not (WIN_S <= a <= b <= WIN_E):
                bad_t.append(r["finding_id"])
        except ValueError:
            bad_t.append(r["finding_id"])
    res.append((not bad_t, "first/last seen are YYYY-MM-DD HH:MM:SS, inside the hunt window, first <= last"
                + (f" (bad: {bad_t[:5]})" if bad_t else "")))
    res.append((all(r["query_count"].isdigit() and int(r["query_count"]) > 0 for r in data),
                "query_count is a whole number above 0"))
    res.append((all(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=\S+", r["key_metric"]) for r in data),
                "key_metric looks like name=value"))
    res.append((all(len(r["evidence"]) >= 20 for r in data), "every row has evidence (20+ characters)"))

    # blocklist
    lines = [l.strip() for l in bpath.read_text(encoding="utf-8-sig").splitlines()]
    doms = [l for l in lines if l and not l.startswith("#")]
    res.append((len(doms) > 0, f"blocklist.txt has domains ({len(doms)})"))
    res.append((all(re.fullmatch(r"[a-z0-9-]+\.example", d) for d in doms),
                "blocklist lines are lower-case registered domains ending in .example, no wildcards"))
    res.append((len(doms) == len(set(doms)), "blocklist has no duplicates"))
    blocked_known = [d for d in doms if d in known]
    res.append((not blocked_known, "blocklist does not block a company or known-vendor domain"
                + (f" (remove: {blocked_known})" if blocked_known else "")))
    seen = set()
    with gzip.open(root / "logs" / "dns-hq.jsonl.gz", "rt", encoding="utf-8") as f:
        for line in f:
            m = re.search(r'"qname":"([^"]+)"', line)
            if m:
                seen.add(".".join(m.group(1).rstrip(".").lower().split(".")[-2:]))
    with gzip.open(root / "logs" / "dns-depots.log.gz", "rt", encoding="utf-8") as f:
        for line in f:
            m = re.search(r"qname=(\S+)", line)
            if m:
                seen.add(".".join(m.group(1).rstrip(".").lower().split(".")[-2:]))
    not_seen = [d for d in doms if d not in seen]
    res.append((not not_seen, "every blocked domain appears in the logs" + (f" (not found: {not_seen[:5]})" if not_seen else "")))

    fails = 0
    for ok, msg in res:
        print(("PASS  " if ok else "FAIL  ") + msg)
        fails += not ok
    print(f"\n{len(res) - fails} PASS, {fails} FAIL")
    return 0 if fails == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
