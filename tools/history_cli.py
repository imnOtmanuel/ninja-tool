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
import sys, json
sys.path.insert(0, TOOLS_ROOT + "/common")
from assets import history

def main():
    if len(sys.argv) < 2:
        print("usage: ninja history <target>")
        return 2
    q = sys.argv[1].strip().lower()
    # strip scheme/path if given, and also try the bare host
    rows = history(q)
    if not rows:
        host = q.split("://")[-1].split("/")[0]
        # pull all rows and filter by host substring
        import sqlite3
        from assets import DB_PATH
        if DB_PATH.exists():
            c = sqlite3.connect(str(DB_PATH))
            try:
                all_rows = c.execute(
                    "SELECT ts, run_dir, unique_findings, by_severity, target FROM runs ORDER BY ts DESC"
                ).fetchall()
            finally:
                c.close()
            rows = [{"ts": r[0], "run_dir": r[1], "unique_findings": r[2],
                     "by_severity": json.loads(r[3] or "{}"), "target": r[4]}
                    for r in all_rows if host in (r[4] or "").lower()]
    if not rows:
        print(f"[!] no history for {sys.argv[1]}")
        return 1
    for r in rows:
        print(json.dumps(r))
    return 0

if __name__ == "__main__":
    sys.exit(main())
