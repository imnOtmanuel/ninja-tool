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
import json
from datetime import datetime, timezone
from pathlib import Path
AUDIT = Path(TOOLS_ROOT + "/logs/audit.jsonl")
def record(action, targets=None, modules=None, exit_code=0, extra=None):
    try:
        AUDIT.parent.mkdir(parents=True, exist_ok=True)
        r = {"ts": datetime.now(timezone.utc).isoformat(), "action": action,
             "targets": targets or [], "modules": modules or [],
             "exit_code": exit_code}
        if extra: r["extra"] = extra
        with AUDIT.open("a", encoding="utf-8") as f: f.write(json.dumps(r) + "\n")
    except Exception: pass
