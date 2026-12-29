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
"""Bundle snapshot history: store route list per target/bundle across runs.
Used by api_js_bundle_diff to report added/removed routes between deploys."""
import json
import hashlib
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

DB_PATH = Path(TOOLS_ROOT + "/data/bundle_history.db")


def _conn():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(str(DB_PATH))
    c.execute("""CREATE TABLE IF NOT EXISTS snapshots (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts TEXT, target TEXT, bundle_url TEXT, sha256 TEXT, routes TEXT
    )""")
    return c


def record(target: str, bundle_url: str, content: str, routes: list) -> str:
    sha = hashlib.sha256((content or "").encode("utf-8", "ignore")).hexdigest()
    c = _conn()
    try:
        c.execute("INSERT INTO snapshots (ts, target, bundle_url, sha256, routes) VALUES (?,?,?,?,?)",
                  (datetime.now(timezone.utc).isoformat(), target, bundle_url, sha,
                   json.dumps(sorted(set(routes)))))
        c.commit()
    finally:
        c.close()
    return sha


def latest(target: str):
    c = _conn()
    try:
        row = c.execute(
            "SELECT ts, sha256, routes FROM snapshots WHERE target=? ORDER BY id DESC LIMIT 1",
            (target,)).fetchone()
        if not row:
            return None
        return {"ts": row[0], "sha256": row[1], "routes": json.loads(row[2] or "[]")}
    finally:
        c.close()


def diff(target: str, new_routes: list) -> dict:
    prev = latest(target)
    new_set = set(new_routes)
    if not prev:
        return {"baseline": True, "added": sorted(new_set), "removed": [], "prev_ts": None}
    prev_set = set(prev["routes"])
    return {
        "baseline": False,
        "added": sorted(new_set - prev_set),
        "removed": sorted(prev_set - new_set),
        "prev_ts": prev["ts"],
        "changed": (new_set != prev_set),
    }
