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
"""Cross-reference nmap service product/version → CVE lookup → enriched findings.

Uses /root/tools/modules/pentest/cve_lookup.py (NVD API) and kev.py (KEV/EPSS).
Emits feed records with tool='cve_lookup', severity by CVSS/KEV, cve=...,
known_exploited, epss_score, cwe (if CVE has one via NVD... we set None).
"""
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, TOOLS_ROOT + "/common")
sys.path.insert(0, TOOLS_ROOT + "/modules/pentest")

try:
    from kev import lookup as _kev_lookup
except Exception:
    _kev_lookup = None


def lookup_cves_for_service(product: str, version: str) -> list:
    """Query NVD for product+version CVEs. Returns list of dicts {id, severity}."""
    if not product:
        return []
    try:
        from cve_lookup import query_nvd
        res = query_nvd(product, version or "")
        if isinstance(res, dict) and res.get("error"):
            return []
        return res if isinstance(res, list) else []
    except Exception:
        return []


def enrich_service(target: str, product: str, version: str) -> list:
    """Return feed records for CVEs of this service."""
    cves = lookup_cves_for_service(product, version)
    out = []
    for c in cves[:10]:
        cid = c.get("cve_id") or c.get("id") or ""
        sev = (c.get("severity") or "unknown").lower()
        if sev == "unknown":
            sev = "medium"
        kev_info = _kev_lookup(cid) if (_kev_lookup and cid) else {"known_exploited": False, "epss_score": None}
        sev_out = "critical" if kev_info.get("known_exploited") else sev
        out.append({
            "ts": datetime.now(timezone.utc).isoformat(),
            "tool": "cve_lookup", "target": target, "severity": sev_out,
            "finding": f"{product} {version} — {cid}: {(c.get('description') or '')[:120]}",
            "raw_ref": cid, "cve": cid,
            "known_exploited": bool(kev_info.get("known_exploited")),
            "epss_score": kev_info.get("epss_score"),
        })
    return out
