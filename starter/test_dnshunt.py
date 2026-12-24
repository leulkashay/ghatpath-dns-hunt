"""Tests for starter/dnshunt.py. Run from your repository folder:

    python starter/test_dnshunt.py -v

At the start, 4 tests pass and 4 fail with NotImplementedError. Make them all pass.
The tests expect the kit's network/ folder next to the starter/ folder.
"""
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import dnshunt  # noqa: E402

UTC = timezone.utc
IST = timezone(timedelta(hours=5, minutes=30))
NET = HERE.parent / "network"


class TestComplete(unittest.TestCase):
    def test_parse_hq_ok(self):
        r = dnshunt.parse_hq_line('{"ts":"2026-11-16T07:18:07.400Z","client":"10.10.1.189","qname":"static.fastcdn.example",'
                                  '"qtype":"A","rcode":"NOERROR","answers":["198.51.100.190"],"resp_len":78}')
        self.assertEqual(r["ts"], datetime(2026, 11, 16, 7, 18, 7, 400000, tzinfo=UTC))
        self.assertEqual(r["qname"], "static.fastcdn.example")
        self.assertEqual(r["answers"], ["198.51.100.190"])

    def test_parse_hq_damaged(self):
        self.assertIsNone(dnshunt.parse_hq_line('{"ts":"2026-11-18T07:34:09.512Z","client":"10.10.2.33","qna'))

    def test_registered_domain(self):
        self.assertEqual(dnshunt.registered_domain("img.fastcdn.example"), "fastcdn.example")
        self.assertEqual(dnshunt.registered_domain("_ldap._tcp.dc._msdcs.gcl.internal"), "gcl.internal")

    def test_entropy(self):
        self.assertEqual(dnshunt.shannon_entropy("aaaa"), 0.0)
        self.assertAlmostEqual(dnshunt.shannon_entropy("abcd"), 2.0)


class TestYours(unittest.TestCase):
    def test_parse_depot_ok(self):
        r = dnshunt.parse_depot_line("2026-11-16 00:00:11.000 client=10.21.0.50 qtype=A "
                                     "qname=time.camvault.example rcode=NOERROR ancount=1 resp_len=77")
        self.assertIsNotNone(r)
        # 00:00:11 IST on 16 Nov is 18:30:11 UTC on 15 Nov
        self.assertEqual(r["ts"], datetime(2026, 11, 15, 18, 30, 11, tzinfo=UTC))
        self.assertEqual(r["client"], "10.21.0.50")
        self.assertEqual(r["qname"], "time.camvault.example")
        self.assertEqual(r["ancount"], 1)
        self.assertEqual(r["resp_len"], 77)
        self.assertEqual(r["source"], "depot")

    def test_parse_depot_damaged(self):
        self.assertIsNone(dnshunt.parse_depot_line(
            "2026-11-19 07:15:02.900 client=10.22.0.42 qtype=A qname=book.ghatpath.example"))
        self.assertIsNone(dnshunt.parse_depot_line(
            "2026-11-21 20:02:44.900 client=10.24.0.43 qtype= qname= rcode=SERVFAIL ancount=0 resp_len=12"))

    def test_normalise(self):
        self.assertEqual(dnshunt.normalise_qname("Api.Ghatpath.Example."), "api.ghatpath.example")
        self.assertEqual(dnshunt.normalise_qname("API.GHATPATH.EXAMPLE"), "api.ghatpath.example")

    def test_host_at(self):
        leases = dnshunt.Leases(NET / "dhcp_leases.csv", NET / "assets.csv")
        # fixed address: Belagavi kiosk
        self.assertEqual(leases.host_at("10.23.0.30", datetime(2026, 11, 18, 9, 0, tzinfo=IST)), "BGM-KSK-01")
        # DHCP address: call centre PC during its shift, and nobody before the shift starts
        self.assertEqual(leases.host_at("10.10.2.30", datetime(2026, 11, 16, 12, 0, tzinfo=IST)), "HQ-CC-01")
        self.assertIsNone(leases.host_at("10.10.2.30", datetime(2026, 11, 16, 3, 0, tzinfo=IST)))


if __name__ == "__main__":
    unittest.main()
