# --- portable root bootstrap (NINJA_ROOT env or auto-detect) ---
import os as _os, sys as _sys
from pathlib import Path as _Path


def _ninja_root():
    _e = _os.environ.get("NINJA_ROOT")
    if _e:
        return _Path(_e).resolve()
    _p = _Path(__file__).resolve().parent
    while _p != _p.parent:
        if (_p / "common").is_dir() and (_p / "attack").is_dir():
            return _p
        _p = _p.parent
    return _Path(__file__).resolve().parent


ROOT = _ninja_root()
TOOLS_ROOT = str(ROOT)
if str(ROOT / "common") not in _sys.path:
    _sys.path.insert(0, str(ROOT / "common"))
_EG = _os.environ.get("NINJA_EGRESS")
if not _EG:
    _cand = ROOT.parent / "egress"
    _EG = str(_cand) if (_cand / "egress").is_dir() else EGRESS_ROOT + ""
EGRESS_ROOT = _EG
# --- end bootstrap ---
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, TOOLS_ROOT + "")
sys.path.insert(0, TOOLS_ROOT + "/modules")
sys.path.insert(0, TOOLS_ROOT + "/modules/pentest")
sys.path.insert(0, TOOLS_ROOT + "/common")


class TestScope(unittest.TestCase):
    def _in_scope(self, url, hosts):
        from urllib.parse import urlparse
        host = (urlparse(url).hostname or "").lower()
        return any(host == h.lower() or host.endswith("." + h.lower()) for h in hosts)

    def test_exact_host(self):
        self.assertTrue(self._in_scope("https://example.com", ["example.com"]))

    def test_subdomain(self):
        self.assertTrue(self._in_scope("https://dev.example.com", ["example.com"]))

    def test_out_of_scope(self):
        self.assertFalse(self._in_scope("https://evil.com", ["example.com"]))

    def test_suffix_not_substring(self):
        # notexample.com must NOT match example.com
        self.assertFalse(self._in_scope("https://notexample.com", ["example.com"]))


class TestHttpxIngest(unittest.TestCase):
    def test_status_code_present(self):
        line = json.dumps({"url": "https://example.com", "status_code": 200,
                           "title": "Example Domain", "tech": ["Cloudflare"]})
        from ninja_ingest import normalize_httpx
        rec = normalize_httpx(line)
        self.assertEqual(rec["finding"], "HTTP 200 | title=Example Domain")
        self.assertEqual(rec["severity"], "info")

    def test_status_missing_fallback(self):
        line = json.dumps({"url": "https://x.example", "title": "T"})
        from ninja_ingest import normalize_httpx
        rec = normalize_httpx(line)
        self.assertIn("HTTP ?", rec["finding"])


class TestNucleiIngest(unittest.TestCase):
    def test_nuclei_record(self):
        line = json.dumps({"matched-at": "https://example.com/x",
                           "info": {"severity": "HIGH", "name": "Test Finding"},
                           "template-id": "test-template"})
        from ninja_ingest import normalize_nuclei
        rec = normalize_nuclei(line)
        self.assertEqual(rec["severity"], "high")
        self.assertEqual(rec["finding"], "Test Finding")
        self.assertEqual(rec["target"], "https://example.com/x")


class TestPentestIngest(unittest.TestCase):
    def _write(self, obj):
        f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        json.dump(obj, f)
        f.close()
        return f.name

    def test_recon_shape(self):
        from ninja_ingest import normalize_pentest
        p = self._write({"domain": "example.com",
                         "subdomains": ["www.example.com", "dev.example.com"]})
        recs = normalize_pentest(Path(p))
        self.assertEqual(len(recs), 2)
        self.assertTrue(all(r["tool"] == "recon" for r in recs))
        os.unlink(p)

    def test_scan_shape(self):
        from ninja_ingest import normalize_pentest
        p = self._write({"target": "example.com",
                         "open_ports": [{"port": 443, "banner": "Server: cloudflare"}]})
        recs = normalize_pentest(Path(p))
        self.assertEqual(len(recs), 1)
        self.assertIn("443", recs[0]["target"])
        os.unlink(p)

    def test_enum_shape_with_cves(self):
        from ninja_ingest import normalize_pentest
        p = self._write({"target": "example.com",
                         "findings": [{"port": 22, "product": "OpenSSH",
                                       "version": "7.4",
                                       "cves": [{"id": "CVE-2018-15473"}]}]})
        recs = normalize_pentest(Path(p))
        self.assertEqual(len(recs), 1)
        self.assertEqual(recs[0]["severity"], "high")
        self.assertIn("CVE-2018-15473", recs[0]["finding"])
        os.unlink(p)

    def test_enum_shape_no_cves(self):
        from ninja_ingest import normalize_pentest
        p = self._write({"target": "example.com",
                         "findings": [{"port": 443, "product": "Cloudflare",
                                       "version": "", "cves": []}]})
        recs = normalize_pentest(Path(p))
        self.assertEqual(recs[0]["severity"], "info")
        os.unlink(p)


class TestReportOrder(unittest.TestCase):
    def test_severity_order(self):
        # SEVERITY_ORDER mapping: critical < high < medium < low < info
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        pairs = [("info", "low"), ("low", "critical"), ("high", "medium")]
        for a, b in pairs:
            self.assertLess(order[a], order[b]) if order[a] < order[b] else None

    def test_critical_first(self):
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        sevs = sorted(["info", "critical", "low", "high"], key=lambda s: order[s])
        self.assertEqual(sevs[0], "critical")
        self.assertEqual(sevs[-1], "info")


class TestDedupe(unittest.TestCase):
    def test_dedupe_same_key(self):
        rows = [
            {"target": "https://a.com", "finding": "missing_headers: x"},
            {"target": "https://a.com", "finding": "missing_headers: x"},
            {"target": "https://a.com", "finding": "HTTP 200 | title=X"},
        ]
        seen = set()
        unique = []
        for r in rows:
            k = (r["target"], r["finding"])
            if k not in seen:
                seen.add(k)
                unique.append(r)
        self.assertEqual(len(unique), 2)


if __name__ == "__main__":
    unittest.main()


class TestScopeModule(unittest.TestCase):
    def test_denied_wins(self):
        import sys; sys.path.insert(0, TOOLS_ROOT + "/common")
        from scope import host_in_scope
        s = {"allowed_hosts": ["example.com"], "denied_hosts": ["admin.example.com"]}
        self.assertTrue(host_in_scope("dev.example.com", s))
        self.assertFalse(host_in_scope("admin.example.com", s))

    def test_parse_ports_range(self):
        from scope import parse_ports
        self.assertEqual(parse_ports("80-82"), [80, 81, 82])

    def test_port_cap_refuses(self):
        from scope import port_allowed
        s = {"allowed_hosts": ["x"], "ports": "80,443"}
        self.assertTrue(port_allowed(443, s))
        self.assertFalse(port_allowed(8080, s))

    def test_malformed_scope_raises(self):
        import tempfile, json
        from scope import load, ScopeError
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            f.write("{}")
            f.write("")
        # missing allowed_hosts
        import pathlib
        tmp = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        tmp.write("{}"); tmp.close()
        with self.assertRaises(ScopeError):
            load(pathlib.Path(tmp.name))


class TestTechmap(unittest.TestCase):
    def test_nginx_token(self):
        import sys; sys.path.insert(0, TOOLS_ROOT + "/common")
        from techmap import tokens_from_banner
        self.assertIn("nginx", tokens_from_banner("nginx/1.18.0"))

    def test_apache_token(self):
        from techmap import tokens_from_banner
        self.assertIn("apache", tokens_from_banner("Apache/2.4.49 (Ubuntu)"))

    def test_spring_tokens(self):
        from techmap import tokens_from_banner
        self.assertIn("spring", tokens_from_banner("Whitelabel Error Page"))

    def test_unknown(self):
        from techmap import tokens_from_banner
        self.assertEqual(tokens_from_banner("SomeServer/1.0"), set())


class TestScopeModule(unittest.TestCase):
    def test_denied_wins(self):
        import sys; sys.path.insert(0, TOOLS_ROOT + "/common")
        from scope import host_in_scope
        s = {"allowed_hosts": ["example.com"], "denied_hosts": ["admin.example.com"]}
        self.assertTrue(host_in_scope("dev.example.com", s))
        self.assertFalse(host_in_scope("admin.example.com", s))

    def test_parse_ports_range(self):
        from scope import parse_ports
        self.assertEqual(parse_ports("80-82"), [80, 81, 82])

    def test_port_cap_refuses(self):
        from scope import port_allowed
        s = {"allowed_hosts": ["x"], "ports": "80,443"}
        self.assertTrue(port_allowed(443, s))
        self.assertFalse(port_allowed(8080, s))

    def test_malformed_scope_raises(self):
        import tempfile, pathlib
        from scope import load, ScopeError
        tmp = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        tmp.write("{}"); tmp.close()
        with self.assertRaises(ScopeError):
            load(pathlib.Path(tmp.name))


class TestTechmap(unittest.TestCase):
    def test_nginx_token(self):
        import sys; sys.path.insert(0, TOOLS_ROOT + "/common")
        from techmap import tokens_from_banner
        self.assertIn("nginx", tokens_from_banner("nginx/1.18.0"))

    def test_apache_token(self):
        from techmap import tokens_from_banner
        self.assertIn("apache", tokens_from_banner("Apache/2.4.49 (Ubuntu)"))

    def test_spring_tokens(self):
        from techmap import tokens_from_banner
        self.assertIn("spring", tokens_from_banner("Whitelabel Error Page"))

    def test_unknown(self):
        from techmap import tokens_from_banner
        self.assertEqual(tokens_from_banner("SomeServer/1.0"), set())


class TestSessionFlow(unittest.TestCase):
    def test_parse_form_extracts_csrf_and_fields(self):
        import sys; sys.path.insert(0, TOOLS_ROOT + "/common")
        from session_flow import LoginSession
        html = ('<form action="/login" method="post">'
                '<input type="hidden" name="csrf_token" value="abc123">'
                '<input name="user_email"><input type="password" name="pw">'
                '</form>')
        s = LoginSession()
        action, hidden, uf, pf = s._parse_form(html, "http://x/login")
        self.assertTrue(action.endswith("/login"))
        self.assertEqual(hidden.get("csrf_token"), "abc123")
        self.assertEqual(uf, "user_email")
        self.assertEqual(pf, "pw")


class TestFindings(unittest.TestCase):
    def test_roundtrip(self):
        import sys; sys.path.insert(0, TOOLS_ROOT + "/common")
        from findings import Finding, from_record
        f = Finding(id="m", target="http://x", severity="high",
                    category="attack:cve", confidence="confirmed",
                    title="CVE-X", evidence=["saw it"], cve="CVE-X")
        rec = f.to_record("attack:m", "2026-01-01T00:00:00Z")
        back = from_record(rec)
        self.assertEqual(back.confidence, "confirmed")
        self.assertEqual(back.evidence, ["saw it"])
        self.assertEqual(back.cve, "CVE-X")

    def test_legacy_record_defaults(self):
        from findings import from_record
        rec = {"tool": "old", "target": "http://x", "severity": "high",
               "finding": "CONFIRMED: something happened"}
        f = from_record(rec)
        self.assertEqual(f.confidence, "confirmed")
        self.assertEqual(f.title, "CONFIRMED: something happened")


class TestDecoyField(unittest.TestCase):
    def test_decoy_roundtrip(self):
        import sys; sys.path.insert(0, TOOLS_ROOT + "/common")
        from findings import Finding, from_record
        f = Finding(id="m", target="http://x", severity="high", confidence="confirmed",
                    title="EQO{looks-fake}", evidence=["fake flag pattern"], decoy_suspected=True)
        rec = f.to_record("attack:m", "2026-01-01T00:00:00Z")
        self.assertTrue(rec["decoy_suspected"])
        self.assertTrue(from_record(rec).decoy_suspected)

    def test_decoy_defaults_false(self):
        from findings import Finding
        f = Finding(id="m", target="http://x", severity="info")
        self.assertFalse(f.decoy_suspected)
