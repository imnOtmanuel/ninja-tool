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
"""Bundle snapshot + diff: fetch SPA JS bundles, record hash/routes/taint
candidates, compare with the previous snapshot for the same host."""
import hashlib
import json
import re
import ssl
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urljoin, urlparse

DATA_DIR = Path(TOOLS_ROOT + "/data/bundles")
SCRIPT_RE = re.compile(
    r'(?:<script[^>]+src|<link[^>]+href)=["\']([^"\']+\.js(?:\?[^"\']*)?)["\']',
    re.IGNORECASE,
)
ROUTE_RE = re.compile(
    r"""(?:["'`]|\b)((?:https?://[a-zA-Z0-9.-]+)?/(?:api|v\d|auth|admin|billing|account|user|users|org|app|apps|project|projects)[a-zA-Z0-9_/.-]*)"""
)
SOURCES = [
    ("location.hash", re.compile(r"location\s*\.\s*hash\b")),
    ("location.search", re.compile(r"location\s*\.\s*search\b")),
    ("location.href", re.compile(r"location\s*\.\s*href\b")),
    ("document.URL", re.compile(r"document\s*\.\s*URL\b")),
    ("document.referrer", re.compile(r"document\s*\.\s*referrer\b")),
    ("window.name", re.compile(r"window\s*\.\s*name\b")),
]
SINKS = [
    ("innerHTML", re.compile(r"\.\s*innerHTML\b")),
    ("outerHTML", re.compile(r"\.\s*outerHTML\b")),
    ("document.write", re.compile(r"document\s*\.\s*write(ln)?\s*\(")),
    ("eval", re.compile(r"\beval\s*\(")),
    ("insertAdjacentHTML", re.compile(r"insertAdjacentHTML\s*\(")),
]
MAX_BUNDLES = 5
MAX_BUNDLE_BYTES = 4 * 1024 * 1024


def fetch(url, timeout=15):
    ctx = ssl.create_default_context()
    req = urllib.request.Request(url, headers={"User-Agent": "NinjaBundle/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            return r.read(MAX_BUNDLE_BYTES).decode("utf-8", "ignore")
    except Exception:
        return ""


def key_for(target):
    host = urlparse(target if "://" in target else f"http://{target}").hostname or "unknown"
    return re.sub(r"[^a-zA-Z0-9_.-]", "_", host.lower())


def take_snapshot(target, timeout=15):
    base = target if target.endswith("/") else target + "/"
    html = fetch(base, timeout)
    if not html:
        return None
    host = urlparse(base).hostname
    bundles, routes, taint = [], set(), set()
    for src in SCRIPT_RE.findall(html)[:MAX_BUNDLES]:
        b = urljoin(base, src)
        if urlparse(b).hostname != host:
            continue
        body = fetch(b, timeout)
        if not body:
            continue
        bundles.append({
            "url": b,
            "sha256": hashlib.sha256(body.encode("utf-8", "ignore")).hexdigest(),
            "size": len(body),
        })
        for m in ROUTE_RE.findall(body):
            p = urlparse(m).path if m.startswith("http") else m
            routes.add(p.rstrip("/"))
        for s_name, s_re in SOURCES:
            for sm in s_re.finditer(body):
                sp = sm.start()
                chunk = body[max(0, sp - 400):min(len(body), sp + 400)]
                for k_name, k_re in SINKS:
                    if k_re.search(chunk):
                        taint.add((s_name, k_name))
                        break
                if len(taint) >= 20:
                    break
            if len(taint) >= 20:
                break
    return {
        "ts": datetime.now(timezone.utc).isoformat(),
        "target": base,
        "bundles": bundles,
        "routes": sorted(routes),
        "taint": sorted([list(t) for t in taint]),
    }


def diff(prev, cur):
    out = {}
    if not prev:
        return {"first_snapshot": True,
                "routes": len(cur.get("routes", [])),
                "taint": len(cur.get("taint", []))}
    pr, cr = set(prev.get("routes", [])), set(cur.get("routes", []))
    out["added_routes"] = sorted(cr - pr)
    out["removed_routes"] = sorted(pr - cr)
    pt = set(tuple(t) for t in prev.get("taint", []))
    ct = set(tuple(t) for t in cur.get("taint", []))
    out["added_taint"] = sorted([list(t) for t in (ct - pt)])
    out["removed_taint"] = sorted([list(t) for t in (pt - ct)])
    prev_h = {b["url"]: b["sha256"] for b in prev.get("bundles", [])}
    cur_h = {b["url"]: b["sha256"] for b in cur.get("bundles", [])}
    out["bundles_changed"] = [u for u in cur_h
                              if u not in prev_h or prev_h[u] != cur_h[u]]
    return out


def save_snapshot(key, snap):
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    p = DATA_DIR / f"{key}.json"
    hist = []
    if p.exists():
        try:
            hist = json.loads(p.read_text(encoding="utf-8")) or []
        except Exception:
            hist = []
    hist.append(snap)
    hist = hist[-20:]
    p.write_text(json.dumps(hist, indent=1), encoding="utf-8")
    return p


def load_last(key):
    p = DATA_DIR / f"{key}.json"
    if not p.exists():
        return None
    try:
        hist = json.loads(p.read_text(encoding="utf-8"))
        return hist[-1] if hist else None
    except Exception:
        return None
