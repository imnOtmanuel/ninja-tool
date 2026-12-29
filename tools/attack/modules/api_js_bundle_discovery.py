"""Discover API endpoints from the SPA's JS bundles.

Fetches root HTML, extracts <script src="...">, fetches each bundle (bounded),
scans for API-like route strings. Reports discovered endpoints. Read-only.
"""
import re
import sys
from pathlib import Path
from urllib.parse import urljoin, urlparse
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from base import AttackModule, Result

SCRIPT_RE = re.compile(
    r'(?:<script[^>]+src|<link[^>]+href)=["\']([^"\']+\.js(?:\?[^"\']*)?)["\']',
    re.IGNORECASE,
)
ROUTE_RE = re.compile(
    r"""(?:["'`]|\b)((?:https?://[a-zA-Z0-9.-]+)?/(?:api|v\d|auth|admin|billing|account|user|users|org|app|apps|project|projects)[a-zA-Z0-9_/.-]*)"""
)

MAX_BUNDLES = 5
MAX_BUNDLE_BYTES = 4 * 1024 * 1024


class ApiJsBundleDiscovery(AttackModule):
    name = "api_js_bundle_discovery"
    cve = None
    severity = "info"
    applies_to = ()
    kind = "http"

    def check(self, target, session):
        base = target.rstrip("/")
        st, _h, html = session.get(base + "/")
        if st == 200 and html:
            scripts = SCRIPT_RE.findall(html)
        else:
            scripts = []
        if not scripts:
            return Result(module=self.name, target=target, confirmed=False,
                          severity=self.severity,
                          evidence="no <script src=*.js> bundles referenced from root")
        endpoints = set()
        bundles_fetched = 0
        for src in scripts[:MAX_BUNDLES]:
            b = urljoin(base + "/", src)
            # only fetch same-host bundles (scope-safe)
            if urlparse(b).hostname != urlparse(base).hostname:
                continue
            bst, _bh, bbody = session.get(b)
            if bst != 200 or not bbody:
                continue
            bundles_fetched += 1
            if len(bbody) > MAX_BUNDLE_BYTES:
                bbody = bbody[:MAX_BUNDLE_BYTES]
            for m in ROUTE_RE.findall(bbody):
                endpoints.add(m)
        if endpoints:
            # write numeric-ID routes for api_idor_batch
            try:
                import json as _json, re as _re
                _num = _re.compile(r"/\d+(?:/|$)")
                _numeric = sorted(e for e in endpoints if _num.search(e))
                if _numeric:
                    Path("/tmp/ninja_numeric_routes.json").write_text(
                        _json.dumps([base + e for e in _numeric]), encoding="utf-8")
            except Exception:
                pass
            ev = f"{bundles_fetched} bundle(s) -> {len(endpoints)} endpoint(s): " + ", ".join(sorted(endpoints)[:30])
            return Result(module=self.name, target=target, confirmed=True,
                          severity=self.severity, evidence=ev)
        return Result(module=self.name, target=target, confirmed=False,
                      severity=self.severity,
                      evidence=f"{bundles_fetched} bundle(s) fetched, no API-like routes matched")
