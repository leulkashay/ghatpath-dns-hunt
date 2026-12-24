"""A first look at the head-office DNS log. Runs as-is; use it as a starting point.

    python starter/first_look.py logs/dns-hq.jsonl.gz
"""
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from dnshunt import IST, parse_hq_line, read_log, registered_domain  # noqa: E402

path = sys.argv[1] if len(sys.argv) > 1 else "logs/dns-hq.jsonl.gz"
records, damaged = read_log(path, parse_hq_line)
print(f"{len(records)} records, {damaged} damaged lines")
print(f"first: {records[0]['ts'].astimezone(IST)}  last: {records[-1]['ts'].astimezone(IST)}")

print("\nTop 15 registered domains:")
for dom, n in Counter(registered_domain(r["qname"]) for r in records).most_common(15):
    print(f"  {n:7d}  {dom}")

print("\nQueries by record type and result:")
for (qt, rc), n in sorted(Counter((r["qtype"], r["rcode"]) for r in records).items()):
    print(f"  {qt:5s} {rc:9s} {n}")

print("\nQueries per hour of the day (IST):")
by_hour = Counter(r["ts"].astimezone(IST).hour for r in records)
for h in range(24):
    print(f"  {h:02d}:00  {'#' * (by_hour[h] // 400)} {by_hour[h]}")
