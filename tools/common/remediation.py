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
"""Remediation KB (config/remediation.json)."""
import json
from pathlib import Path

REMEDIATION_PATH = Path(TOOLS_ROOT + "/config/remediation.json")

def _load():
    if not REMEDIATION_PATH.exists():
        return {}
    try:
        return json.loads(REMEDIATION_PATH.read_text(encoding="utf-8"))
    except Exception:
        return {}

_DATA = _load()

def for_module(module_name: str) -> str:
    return _DATA.get(module_name) or _DATA.get("*") or ""

def for_cwe(cwe: str) -> str:
    if not cwe:
        return ""
    return _DATA.get(cwe.upper()) or ""
