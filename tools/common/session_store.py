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
"""Session token store: named tokens in /root/tools/data/sessions.json (0600)."""
import json
import os
from datetime import datetime, timezone
from pathlib import Path

SESSIONS_PATH = Path(TOOLS_ROOT + "/data/sessions.json")


def _load_all() -> dict:
    if not SESSIONS_PATH.exists():
        return {}
    try:
        return json.loads(SESSIONS_PATH.read_text(encoding="utf-8"))
    except Exception:
        return {}


def _save_all(data: dict) -> None:
    SESSIONS_PATH.parent.mkdir(parents=True, exist_ok=True)
    SESSIONS_PATH.write_text(json.dumps(data, indent=2), encoding="utf-8")
    try:
        os.chmod(SESSIONS_PATH, 0o600)
    except OSError:
        pass


def save(name: str, token: str, target: str = "", expires_in: int | None = None,
         extra: dict | None = None) -> None:
    data = _load_all()
    rec = {"token": token, "target": target, "created": datetime.now(timezone.utc).isoformat()}
    if expires_in:
        try:
            rec["expires_in"] = int(expires_in)
        except (TypeError, ValueError):
            pass
    if extra:
        rec["extra"] = extra
    data[name] = rec
    _save_all(data)


def load(name: str) -> dict | None:
    return _load_all().get(name)


def token(name: str) -> str | None:
    rec = load(name)
    return rec.get("token") if rec else None


def list_sessions() -> list:
    return sorted(_load_all().keys())


def remove(name: str) -> bool:
    data = _load_all()
    if name in data:
        del data[name]
        _save_all(data)
        return True
    return False


if __name__ == "__main__":
    import sys
    if "--list" in sys.argv:
        for n in list_sessions():
            print(n)
    elif "--show" in sys.argv and len(sys.argv) > 2:
        print(json.dumps(load(sys.argv[2]), indent=2))
    else:
        print("usage: session_store.py --list | --show <name>")
