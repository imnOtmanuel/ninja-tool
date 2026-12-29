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
"""Basic-auth default-credentials check — non-destructive.

Only runs when the target returns 401 with a Basic WWW-Authenticate challenge.
Tries pairs from config/creds.txt (or a tiny default list if the file is
missing), confirms on 200. Severity: high when confirmed.
"""
import base64
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from base import AttackModule, Result

CREDS_FILE = Path(TOOLS_ROOT + "/config/creds.txt")
DEFAULT_PAIRS = [("admin", "admin"), ("root", "root"), ("admin", "password")]


class AuthDefaultCreds(AttackModule):
    name = "auth_default_creds"
    cve = None
    severity = "high"
    applies_to = ()
    kind = "http"

    def _pairs(self):
        if CREDS_FILE.exists():
            out = []
            for line in CREDS_FILE.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line or line.startswith("#") or ":" not in line:
                    continue
                u, p = line.split(":", 1)
                out.append((u.strip(), p.strip()))
            if out:
                return out
        return DEFAULT_PAIRS

    def check(self, target: str, session) -> Result:
        base = target.rstrip("/")
        st, hdrs, _ = session.get(base + "/")
        if st != 401:
            return Result(module=self.name, target=target, confirmed=False,
                          severity=self.severity,
                          evidence=f"not a basic-auth challenge (status {st})")
        www = (hdrs.get("www-authenticate") or "").lower()
        if "basic" not in www:
            return Result(module=self.name, target=target, confirmed=False,
                          severity=self.severity,
                          evidence=f"401 but not basic auth (WWW-Authenticate: {www or 'none'})")
        for user, pw in self._pairs():
            tok = base64.b64encode(f"{user}:{pw}".encode()).decode()
            st2, _h2, _b2 = session.get(base + "/", headers={"Authorization": f"Basic {tok}"})
            if st2 == 200:
                return Result(module=self.name, target=target, confirmed=True,
                              severity=self.severity,
                              evidence=f"default creds work: {user}:{pw}")
        return Result(module=self.name, target=target, confirmed=False,
                      severity=self.severity,
                      evidence=f"basic auth present; none of {len(self._pairs())} pairs worked")
