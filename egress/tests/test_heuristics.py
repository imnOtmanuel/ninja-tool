import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from egress.heuristics import Hop, Trace, score_trace

class TestHeuristics(unittest.TestCase):
    def test_clean_chain(self):
        t = Trace(hops=[Hop("example.com", "93.184.216.34", asn="AS15133",
                            ttl=60, cert_cn="example.com",
                            cert_san=["example.com", "www.example.com"])])
        r = score_trace(t)
        self.assertEqual(r.verdict, "clean")
        self.assertEqual(r.score, 0)

    def test_cert_mismatch_flags(self):
        t = Trace(hops=[Hop("bank.example", "1.2.3.4", cert_cn="evil.example")])
        r = score_trace(t)
        self.assertTrue(any("cert CN/SAN" in x for x in r.reasons))

    def test_asn_change_flags(self):
        t = Trace(hops=[
            Hop("a.example", "1.1.1.1", asn="AS1111"),
            Hop("b.example", "2.2.2.2", asn="AS2222", status=302),
        ])
        r = score_trace(t)
        self.assertTrue(any("ASN changed" in x for x in r.reasons))

    def test_low_ttl_flags(self):
        t = Trace(hops=[Hop("x.example", "1.2.3.4", ttl=30)])
        r = score_trace(t)
        self.assertTrue(any("low TTL" in x for x in r.reasons))

    def test_combined_likely_trap(self):
        t = Trace(hops=[
            Hop("a.example", "1.1.1.1", asn="AS1111", ttl=30, cert_cn="other.example"),
            Hop("b.example", "2.2.2.2", asn="AS2222", status=302),
        ])
        r = score_trace(t)
        self.assertEqual(r.verdict, "likely-trap")

if __name__ == "__main__":
    unittest.main()
