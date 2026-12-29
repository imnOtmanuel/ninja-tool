#!/usr/bin/env python3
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
"""ninja nmap — import nmap XML from Termux bridge into feed + CVE lookup."""
import json
import sys
from pathlib import Path

sys.path.insert(0, TOOLS_ROOT + "/common")
from nmap_import import find_xml, import_xml, parse_xml

def main():
    xp = None
    if "--import" in sys.argv:
        i = sys.argv.index("--import")
        xp = Path(sys.argv[i + 1]) if i + 1 < len(sys.argv) else find_xml()
    else:
        xp = find_xml()
    if not xp or not Path(xp).exists():
        print("[!] no nmap_out.xml found — run ~/nmap_bridge.sh <target> in Termux first")
        return 2
    feed = Path(TOOLS_ROOT + "/feed.jsonl")
    n = import_xml(Path(xp), feed)
    print(f"[*] imported {n} nmap record(s) from {xp} into {feed}")

    if "--cve" in sys.argv:
        try:
            from nmap_cve import enrich_service
            recs = parse_xml(Path(xp))
            seen = set()
            cve_recs = []
            for r in recs:
                f = r.get("finding", "")
                # parse product/version from finding "open/tcp svc product version"
                parts = f.split()
                if len(parts) >= 3:
                    product = " ".join(parts[2:])
                    if product and product not in seen:
                        seen.add(product)
                        cve_recs.extend(enrich_service(r.get("target", ""), product, ""))
            if cve_recs:
                with feed.open("a", encoding="utf-8") as fh:
                    for c in cve_recs:
                        fh.write(json.dumps(c) + "\n")
                print(f"[*] cve lookup: {len(cve_recs)} CVE finding(s) added to {feed}")
            else:
                print("[*] cve lookup: no CVEs matched")
        except Exception as e:
            print(f"[!] cve lookup failed: {e}")
    return 0

if __name__ == "__main__":
    sys.exit(main())
