"""Discover routes from JS bundles, then probe each unauthenticated."""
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
MAX_ROUTES = 120


class ApiJsBundleRouteEnum(AttackModule):
    name = "api_js_bundle_route_enum"
    cve = None
    severity = "critical"
    applies_to = ()
    kind = "http"

    def check(self, target, session):
        base = target.rstrip("/")
        host = urlparse(base).netloc.lower()
        st, _h, html = session.get(base + "/")
        if st != 200 or not html:
            return Result(module=self.name, target=target, confirmed=False,
                          severity=self.severity, evidence="root HTML unavailable")
        scripts = SCRIPT_RE.findall(html)
        if not scripts:
            return Result(module=self.name, target=target, confirmed=False,
                          severity=self.severity, evidence="no <script src=*.js> bundles referenced")
        routes = set()
        bundles_fetched = 0
        for src in scripts[:MAX_BUNDLES]:
            b = urljoin(base + "/", src)
            if urlparse(b).netloc.lower() != host:
                continue
            bst, _bh, bbody = session.get(b)
            if bst != 200 or not bbody:
                continue
            bundles_fetched += 1
            if len(bbody) > MAX_BUNDLE_BYTES:
                bbody = bbody[:MAX_BUNDLE_BYTES]
            for m in ROUTE_RE.findall(bbody):
                p = urlparse(m).path if m.startswith("http") else m
                routes.add(p.rstrip("/"))
        if not routes:
            return Result(module=self.name, target=target, confirmed=False,
                          severity=self.severity,
                          evidence=f"{bundles_fetched} bundle(s) fetched, no API routes matched")
        open_hits = []
        protected = 0
        tested = 0
        for r in sorted(routes)[:MAX_ROUTES]:
            tested += 1
            st3, h3, b3 = session.get(base + r)
            if st3 == 200 and b3:
                if "application/json" in (h3.get("content-type", "") or "") or b3.lstrip().startswith(("{", "[")):
                    open_hits.append((r, len(b3)))
            elif st3 in (401, 403):
                protected += 1
        if open_hits:
            return Result(module=self.name, target=target, confirmed=True,
                          severity=self.severity,
                          evidence=f"tested {tested} routes, {len(open_hits)} returned 200 JSON unauthenticated: " +
                                   "; ".join(f"{r}({n}b)" for r, n in open_hits[:12]))
        return Result(module=self.name, target=target, confirmed=False,
                      severity=self.severity,
                      evidence=f"tested {tested} routes from {bundles_fetched} bundle(s), {protected} protected (401/403), none open 200 JSON")
