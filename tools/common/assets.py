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
"""SQLite asset history: records every run per target for 'ninja history'."""
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

DB_PATH = Path(TOOLS_ROOT + "/data/assets.db")

def _conn():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(str(DB_PATH))
    c.execute("""CREATE TABLE IF NOT EXISTS runs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts TEXT, target TEXT, run_dir TEXT,
        unique_findings INTEGER, by_severity TEXT
    )""")
    return c

def record_run(target: str, run_dir: str, unique_findings: int, by_severity: dict):
    c = _conn()
    try:
        c.execute("INSERT INTO runs (ts, target, run_dir, unique_findings, by_severity) VALUES (?,?,?,?,?)",
                  (datetime.now(timezone.utc).isoformat(), target, run_dir,
                   unique_findings, json.dumps(by_severity)))
        c.commit()
    finally:
        c.close()



def _prune(target: str, keep: int = 500):
    c = _conn()
    try:
        c.execute("DELETE FROM runs WHERE target=? AND id NOT IN (SELECT id FROM runs WHERE target=? ORDER BY ts DESC LIMIT ?)",
                  (target, target, keep))
        c.commit()
    finally:
        c.close()
    _prune(target)


def history(target: str):
    c = _conn()
    try:
        rows = c.execute("SELECT ts, run_dir, unique_findings, by_severity FROM runs WHERE target=? ORDER BY ts DESC LIMIT 20", (target,)).fetchall()
        return [{"ts": r[0], "run_dir": r[1], "unique_findings": r[2],
                 "by_severity": json.loads(r[3] or "{}")} for r in rows]
    finally:
        c.close()
