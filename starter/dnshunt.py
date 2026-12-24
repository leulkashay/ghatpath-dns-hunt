"""Helpers for the Ghatpath DNS hunt (Torodo Cyber Security, Task 3).

Python 3.9+ standard library only. Some functions are complete; the ones
marked TODO are yours to write. Run the tests from your repository folder:

    python starter/test_dnshunt.py -v

Every record produced by the parsers has the same shape:

    {"ts": <timezone-aware datetime>, "client": "10.10.1.189",
     "qname": "static.fastcdn.example", "qtype": "A", "rcode": "NOERROR",
     "answers": [...], "resp_len": 78, "source": "hq" or "depot"}
"""
from __future__ import annotations

import csv
import gzip
import json
import math
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, Iterator, Optional

UTC = timezone.utc
IST = timezone(timedelta(hours=5, minutes=30))


def open_text(path):
    """Open a .gz or plain text file for reading as UTF-8 text."""
    path = str(path)
    if path.endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8")
    return open(path, encoding="utf-8")


def parse_hq_line(line: str) -> Optional[dict]:
    """Parse one line of logs/dns-hq.jsonl.gz. Returns None for a damaged line."""
    try:
        r = json.loads(line)
        ts = datetime.strptime(r["ts"], "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=UTC)
        return {"ts": ts, "client": r["client"], "qname": r["qname"], "qtype": r["qtype"],
                "rcode": r["rcode"], "answers": list(r.get("answers", [])), "resp_len": int(r["resp_len"]),
                "source": "hq"}
    except (ValueError, KeyError, TypeError):
        return None


def parse_depot_line(line: str) -> Optional[dict]:
    """Parse one line of logs/dns-depots.log.gz. Returns None for a damaged line.

    TODO:
    - The timestamp has no time zone. Read LOG-FORMATS.md and attach the right one,
      so that the returned "ts" is timezone-aware and compares correctly with HQ records.
    - Fields after the timestamp are key=value pairs.
    - The answers are not logged: use "answers": [] and add "ancount": <int>.
    - A line with a missing or empty field is damaged: return None.
    """
    raise NotImplementedError("parse_depot_line")


def read_log(path, parser: Callable[[str], Optional[dict]]) -> tuple[list[dict], int]:
    """Read a whole log with the given parser. Returns (records, number_of_damaged_lines)."""
    records, damaged = [], 0
    with open_text(path) as f:
        for line in f:
            line = line.rstrip("\n")
            if not line.strip():
                continue
            rec = parser(line)
            if rec is None:
                damaged += 1
            else:
                records.append(rec)
    return records, damaged


def normalise_qname(qname: str) -> str:
    """TODO: return the name in the form you will use for counting.

    DNS names are not case-sensitive, and a trailing dot means the same name.
    'Api.Ghatpath.Example.' and 'api.ghatpath.example' must give the same result.
    """
    raise NotImplementedError("normalise_qname")


def registered_domain(qname: str) -> str:
    """Last two labels of a (normalised) name: 'img.fastcdn.example' -> 'fastcdn.example'.

    This shortcut is only correct for this sanitised data set (every public name ends
    in .example and internal names in .gcl.internal). Real data needs a public-suffix list.
    """
    parts = qname.rstrip(".").lower().split(".")
    return ".".join(parts[-2:])


def shannon_entropy(s: str) -> float:
    """Shannon entropy in bits per character. Random-looking strings score high."""
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


class Leases:
    """Answers the question: which device had this IP address at this moment?"""

    def __init__(self, leases_csv, assets_csv):
        self.static: dict[str, str] = {}
        self.leases: dict[str, list[tuple[datetime, datetime, str]]] = {}
        with open(assets_csv, encoding="utf-8", newline="") as f:
            for r in csv.DictReader(f):
                if r["ip_assignment"] == "static" and r["static_ip"]:
                    self.static[r["static_ip"]] = r["hostname"]
        with open(leases_csv, encoding="utf-8", newline="") as f:
            for r in csv.DictReader(f):
                s = datetime.strptime(r["lease_start_utc"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
                e = datetime.strptime(r["lease_end_utc"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
                self.leases.setdefault(r["ip"], []).append((s, e, r["hostname"]))

    def host_at(self, ip: str, ts: datetime) -> Optional[str]:
        """TODO: return the hostname that held `ip` at time `ts`, or None.

        - Fixed addresses (servers, printers, kiosks, CCTV recorders) come from assets.csv.
        - Other addresses: find the lease interval with start <= ts < end.
        - `ts` is timezone-aware; the lease times are UTC.
        """
        raise NotImplementedError("Leases.host_at")
