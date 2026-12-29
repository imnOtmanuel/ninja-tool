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
import sys
from pathlib import Path
sys.path.insert(0, TOOLS_ROOT + "/common")
from mitm_import import find_flows, import_flows

def main():
    fp = None
    if "--import" in sys.argv:
        i = sys.argv.index("--import")
        fp = Path(sys.argv[i+1]) if i+1 < len(sys.argv) else find_flows()
    else:
        fp = find_flows()
    if not fp or not Path(fp).exists():
        print("[!] no mitm_flows.jsonl found — export flows in Termux first (see README)")
        return 2
    feed = Path(TOOLS_ROOT + "/feed.jsonl")
    n = import_flows(Path(fp), feed)
    print(f"[*] imported {n} mitm flow(s) from {fp} into {feed}")
    return 0

if __name__ == "__main__":
    sys.exit(main())
