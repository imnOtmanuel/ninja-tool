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
"""Per-engagement scope files: config/scopes/<name>.json.

Each scope is validated on load (allowed_hosts required, notes recommended).
"""
import json
from pathlib import Path

SCOPES_DIR = Path(TOOLS_ROOT + "/config/scopes")


def list_scopes():
    if not SCOPES_DIR.exists():
        return []
    return sorted(p.stem for p in SCOPES_DIR.glob("*.json"))


def path_for(name):
    return SCOPES_DIR / f"{name}.json"


def load(name):
    p = path_for(name)
    if not p.exists():
        raise FileNotFoundError(f"scope '{name}' not found at {p}")
    data = json.loads(p.read_text(encoding="utf-8"))
    if not data.get("allowed_hosts"):
        raise ValueError(f"scope '{name}' has no allowed_hosts")
    if not data.get("notes"):
        raise ValueError(f"scope '{name}' has no notes (authorization reference)")
    return data


def save(name, data):
    SCOPES_DIR.mkdir(parents=True, exist_ok=True)
    if not data.get("allowed_hosts"):
        raise ValueError("allowed_hosts required")
    if not data.get("notes"):
        raise ValueError("notes required (authorization reference)")
    path_for(name).write_text(json.dumps(data, indent=2), encoding="utf-8")
    return path_for(name)
