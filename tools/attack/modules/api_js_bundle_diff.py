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
"""Compare the current JS-bundle route set with the last snapshot for the target.

First run: stores a baseline, reports not confirmed (nothing to diff yet).
Subsequent runs: confirms when routes were added or removed since the last
snapshot — signals a deploy/feature change to review. Feeds continuous
frontend intelligence (new API endpoints = new attack surface).
"""
import re
import sys
from pathlib import Path
from urllib.parse import urljoin, urlparse
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, TOOLS_ROOT + "/common")
from base import AttackModule, Result
from bundle_history import record as _record, diff as _diff

SCRIPT_RE = re.compile(
    r'(?:<script[^>]+src|<link[^>]+href)=["\']([^"\']+\.js(?:\?[^"\']*)?)["\']',
    re.IGNORECASE)
ROUTE_RE = re.compile(
    r"""(?:["'`]|\b)((?:https?://[a-zA-Z0-9.-]+)?/(?:api|v\d|auth|admin|billing|account|user|users|org|app|apps|project|projects)[a-zA-Z0-9_/.-]*)"""
)
MAX_BUNDLES = 5
MAX_BUNDLE_BYTES = 4 * 1024 * 1024


class ApiJsBundleDiff(AttackModule):
    name = "api_js_bundle_diff"
    cve = None
    severity = "low"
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
        bundles = 0
        last_url = ""
        last_body = ""
        for src in scripts[:MAX_BUNDLES]:
            b = urljoin(base + "/", src)
            if urlparse(b).netloc.lower() != host:
                continue
            bst, _bh, body = session.get(b)
            if bst != 200 or not body:
                continue
            bundles += 1
            if len(body) > MAX_BUNDLE_BYTES:
                body = body[:MAX_BUNDLE_BYTES]
            last_url = b
            last_body = body
            for m in ROUTE_RE.findall(body):
                p = urlparse(m).path if m.startswith("http") else m
                routes.add(p.rstrip("/"))
        if not routes:
            return Result(module=self.name, target=target, confirmed=False,
                          severity=self.severity,
                          evidence=f"{bundles} bundle(s) fetched, no API routes to snapshot")
        d = _diff(target, sorted(routes))
        _record(target, last_url, last_body, sorted(routes))
        if d.get("baseline"):
            return Result(module=self.name, target=target, confirmed=False,
                          severity=self.severity,
                          evidence=f"baseline stored for {target}: {len(routes)} routes ({bundles} bundle(s))")
        if d.get("changed"):
            ev = f"bundle changed since {d.get('prev_ts','?')}: +{len(d['added'])} added, -{len(d['removed'])} removed"
            if d["added"]:
                ev += " | added: " + ", ".join(d["added"][:8])
            if d["removed"]:
                ev += " | removed: " + ", ".join(d["removed"][:8])
            return Result(module=self.name, target=target, confirmed=True,
                          severity=self.severity, evidence=ev)
        return Result(module=self.name, target=target, confirmed=False,
                      severity=self.severity,
                      evidence=f"no route changes since {d.get('prev_ts','?')} ({len(routes)} routes)")
