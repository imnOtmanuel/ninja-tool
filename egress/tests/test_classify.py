import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from egress.heuristics import Hop
from egress.classify import classify_hop, detect_ip_change

class TestClassify(unittest.TestCase):
    def test_cloudflare_asn(self):
        h = Hop("x.example", "1.2.3.4", asn="AS13335", banner=None)
        c = classify_hop(h)
        self.assertEqual(c.cdn, "Cloudflare")

    def test_banner_cdn(self):
        h = Hop("x.example", "1.2.3.4", banner="server: cloudflare")
        c = classify_hop(h)
        self.assertEqual(c.cdn, "Cloudflare")

    def test_ip_change(self):
        a = Hop("x.example", "1.1.1.1")
        b = Hop("x.example", "2.2.2.2")
        self.assertTrue(detect_ip_change(a, b))

    def test_no_ip_change(self):
        a = Hop("x.example", "1.1.1.1")
        b = Hop("x.example", "1.1.1.1")
        self.assertFalse(detect_ip_change(a, b))

if __name__ == "__main__":
    unittest.main()
