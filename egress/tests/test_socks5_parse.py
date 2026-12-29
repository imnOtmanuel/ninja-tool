import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from egress import socks5 as s5

class FakeSock:
    def __init__(self, incoming):
        self.incoming = bytearray(incoming)
        self.sent = bytearray()
        self.closed = False
    def recv(self, n):
        chunk = bytes(self.incoming[:n]); del self.incoming[:n]; return chunk
    def sendall(self, b): self.sent += b
    def settimeout(self, t): pass
    def close(self): self.closed = True

class TestSocks5Parse(unittest.TestCase):
    def test_send_connect_domain_atyp(self):
        s = FakeSock(b"")
        s5._send_connect(s, "example.com", 443)
        self.assertEqual(s.sent[0], 5)
        self.assertEqual(s.sent[1], 1)
        self.assertEqual(s.sent[3], 3)
        self.assertEqual(s.sent[4], 11)
        self.assertEqual(bytes(s.sent[5:16]), b"example.com")
        self.assertEqual(bytes(s.sent[16:18]), b"\x01\xbb")

    def test_send_connect_ipv4_atyp(self):
        s = FakeSock(b"")
        s5._send_connect(s, "1.2.3.4", 80)
        self.assertEqual(s.sent[3], 1)
        self.assertEqual(bytes(s.sent[4:8]), b"\x01\x02\x03\x04")

    def test_read_connect_reply_ok(self):
        s = FakeSock(bytes([5, 0, 0, 1, 1, 2, 3, 4, 0, 80]))
        s5._read_connect_reply(s)

    def test_read_connect_reply_fail(self):
        s = FakeSock(bytes([5, 5, 0, 1, 0, 0, 0, 0, 0, 0]))
        with self.assertRaises(s5.Socks5Error):
            s5._read_connect_reply(s)

if __name__ == "__main__":
    unittest.main()
