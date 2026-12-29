import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from egress.hook import _parse_status_line

class TestStatusParse(unittest.TestCase):
    def test_ok(self):
        st, h = _parse_status_line(b"HTTP/1.1 200 OK\r\nServer: x\r\n")
        self.assertEqual(st, 200)
        self.assertEqual(h.get("Server"), "x")

    def test_empty(self):
        st, h = _parse_status_line(b"")
        self.assertEqual(st, 0)
        self.assertEqual(h, {})

    def test_garbage(self):
        st, h = _parse_status_line(b"not http at all")
        self.assertEqual(st, 0)

    def test_one_token(self):
        st, h = _parse_status_line(b"HTTP/1.1")
        self.assertEqual(st, 0)

if __name__ == "__main__":
    unittest.main()
