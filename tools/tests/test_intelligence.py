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
"""Unit tests: kev, remediation, correlate, assets, module surface, CWE map."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, TOOLS_ROOT + "/common")
sys.path.insert(0, TOOLS_ROOT + "/attack")


class TestKev(unittest.TestCase):
    def test_lookup_known(self):
        import kev
        r = kev.lookup("CVE-2021-41773")
        self.assertTrue(r["known_exploited"])

    def test_lookup_unknown(self):
        import kev
        r = kev.lookup("CVE-1999-99999")
        self.assertFalse(r["known_exploited"])
        self.assertIsNone(r["epss_score"])

    def test_lookup_none(self):
        import kev
        self.assertFalse(kev.lookup(None)["known_exploited"])


class TestRemediation(unittest.TestCase):
    def test_for_module_known(self):
        import remediation
        s = remediation.for_module("http_trace_enabled")
        self.assertTrue(s)
        self.assertIn("TRACE", s)

    def test_for_module_unknown(self):
        import remediation
        s = remediation.for_module("no_such_module")
        self.assertIsInstance(s, str)


class TestCorrelate(unittest.TestCase):
    def test_kev_beats_unconfirmed_high(self):
        import correlate
        r = correlate.correlate([
            {"target": "x", "severity": "high", "finding": "unconfirmed high", "confidence": "informational"},
            {"target": "x", "severity": "medium", "finding": "confirmed kev", "confidence": "confirmed",
             "known_exploited": True, "epss_score": 0.9},
        ])
        self.assertEqual(r["priority"][0]["finding"], "confirmed kev")

    def test_groups_by_target(self):
        import correlate
        r = correlate.correlate([
            {"target": "a", "severity": "info", "finding": "f1"},
            {"target": "b", "severity": "info", "finding": "f2"},
        ])
        self.assertIn("a", r["by_target"])
        self.assertIn("b", r["by_target"])


class TestAssets(unittest.TestCase):
    def test_record_and_history(self):
        import assets, uuid
        target = f"testcorp-{uuid.uuid4().hex[:8]}.example"
        assets.record_run(target, "/tmp/r1", 3, {"high": 1, "info": 2})
        after = assets.history(target)
        self.assertEqual(len(after), 1)
        self.assertEqual(after[0]["unique_findings"], 3)


class TestModuleSurface(unittest.TestCase):
    def test_all_modules_load_and_have_contract(self):
        import importlib.util
        from base import AttackModule
        mod_dir = Path(TOOLS_ROOT + "/attack/modules")
        files = sorted(p for p in mod_dir.glob("*.py") if not p.name.startswith("_"))
        self.assertGreater(len(files), 40)
        loaded = 0
        for f in files:
            spec = importlib.util.spec_from_file_location(f.stem, f)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            found = False
            for name in dir(mod):
                obj = getattr(mod, name)
                if isinstance(obj, type) and issubclass(obj, AttackModule) and obj is not AttackModule:
                    inst = obj()
                    self.assertTrue(hasattr(inst, "name") and inst.name)
                    self.assertTrue(hasattr(inst, "severity") and inst.severity)
                    self.assertTrue(callable(getattr(inst, "check")))
                    found = True
                    loaded += 1
                    break
            self.assertTrue(found, f"{f.name} has no AttackModule subclass")
        self.assertGreaterEqual(loaded, 40)


class TestCweMap(unittest.TestCase):
    def test_modules_have_cwe(self):
        from findings import CWE_MAP
        mod_dir = Path(TOOLS_ROOT + "/attack/modules")
        modules = [p.stem for p in mod_dir.glob("*.py") if not p.name.startswith("_")]
        missing = [m for m in modules if m not in CWE_MAP]
        self.assertLessEqual(len(missing), 3, f"modules without CWE: {missing}")


if __name__ == "__main__":
    unittest.main()


class TestBundleDiff(unittest.TestCase):
    def setUp(self):
        import sys
        sys.path.insert(0, TOOLS_ROOT + "/common")
        import bundle_diff as bd
        self.bd = bd

    def test_snapshot_and_diff_added_route(self):
        bd = self.bd
        orig = bd.fetch
        html = '<html><script src="/app.js"></script></html>'
        js_v1 = 'fetch("/api/plans"); var x = location.hash; el.innerHTML = x;'
        js_v2 = 'fetch("/api/plans"); fetch("/api/admin/users"); var x = location.hash; el.innerHTML = x;'
        store = {}

        def fake_fetch(url, timeout=15):
            if url.endswith("/") or url.endswith("/index.html"):
                return html
            if url.endswith("/app.js"):
                return store.get("js", js_v1)
            return ""

        bd.fetch = fake_fetch
        try:
            snap1 = bd.take_snapshot("http://x.example")
            store["js"] = js_v2
            snap2 = bd.take_snapshot("http://x.example")
            d = bd.diff(snap1, snap2)
            self.assertTrue(d["added_routes"])
            self.assertIn("/api/admin/users", d["added_routes"])
            self.assertTrue(d["bundles_changed"])
            self.assertIn("/api/plans", snap1["routes"])
        finally:
            bd.fetch = orig

    def test_first_snapshot_no_prev(self):
        bd = self.bd
        d = bd.diff(None, {"routes": ["/api/a"], "taint": [["location.hash", "innerHTML"]], "bundles": []})
        self.assertTrue(d.get("first_snapshot"))


class TestAttackPath(unittest.TestCase):
    def test_graph_and_chain_candidate(self):
        import sys
        sys.path.insert(0, TOOLS_ROOT + "/common")
        from attack_path import build_graph, render_tree
        rows = [
            {"target": "https://h.example/", "finding": "health endpoint exposes version 1.0.0", "severity": "low", "tool": "attack:http_security_headers_deep"},
            {"target": "https://h.example/", "finding": "CONFIRMED: CVE-2021-41773 — traversal", "severity": "critical", "cve": "CVE-2021-41773", "tool": "attack:cve_verify_apache_traversal"},
            {"target": "https://h.example/api/x", "finding": "HTTP 200", "severity": "info", "tool": "httpx"},
        ]
        g = build_graph(rows)
        self.assertEqual(g["hosts"], 1)
        self.assertTrue(any(n["type"] == "host" for n in g["nodes"]))
        self.assertTrue(any(n["type"] == "endpoint" for n in g["nodes"]))
        self.assertTrue(g["chain_candidates"])
        self.assertEqual(g["chain_candidates"][0]["host"], "h.example")
        tree = render_tree(g)
        self.assertIn("h.example", tree)
        self.assertIn("Chain candidates", tree)

    def test_no_chain_without_both(self):
        from attack_path import build_graph
        g = build_graph([{"target": "https://x.example/", "finding": "HTTP 200", "severity": "info"}])
        self.assertEqual(g["chain_candidates"], [])


class TestAttackPathHtml(unittest.TestCase):
    def test_render_html_contains_canvas_and_nodes(self):
        from attack_path import render_html
        g = {"hosts": 1, "nodes": [{"id": "h.example", "type": "host"}],
             "edges": [], "chain_candidates": []}
        html = render_html(g)
        self.assertIn("<canvas", html)
        self.assertIn("h.example", html)
        self.assertIn("requestAnimationFrame", html)
