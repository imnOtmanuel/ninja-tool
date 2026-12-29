"""Decode a supplied JWT (NINJA_JWT env or auth.json jwt) and flag weak config."""
import base64, json, os, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from base import AttackModule, Result

def _b64d(s):
    s += "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s)

class HttpJwtConfigCheck(AttackModule):
    name = "http_jwt_config_check"
    cve = None
    severity = "medium"
    applies_to = ()
    kind = "http"

    def check(self, target, session):
        tok = os.environ.get("NINJA_JWT", "")
        if not tok and getattr(session, "auth", None):
            tok = (session.auth.get("jwt") or
                   (session.auth.get("default") or {}).get("jwt") or "")
        if not tok or tok.count(".") != 2:
            return Result(module=self.name, target=target, confirmed=False,
                          severity=self.severity,
                          evidence="no JWT supplied (set NINJA_JWT or auth.json jwt)")
        try:
            hdr = json.loads(_b64d(tok.split(".")[0]))
            payload = json.loads(_b64d(tok.split(".")[1]))
        except Exception as e:
            return Result(module=self.name, target=target, confirmed=False,
                          severity=self.severity, evidence=f"could not decode JWT: {e}")
        issues = []
        if (hdr.get("alg") or "").lower() == "none":
            issues.append("alg:none")
        exp = payload.get("exp")
        if exp:
            import time
            ttl = int(exp) - int(time.time())
            if ttl > 86400:
                issues.append(f"exp {ttl//3600}h from now (>24h)")
        for k in ("iss", "aud"):
            if not payload.get(k):
                issues.append(f"missing {k}")
        if issues:
            return Result(module=self.name, target=target, confirmed=True,
                          severity=self.severity,
                          evidence="; ".join(issues) + f" | alg={hdr.get('alg')} sub={payload.get('sub')}")
        return Result(module=self.name, target=target, confirmed=False,
                      severity=self.severity,
                      evidence=f"JWT config looks ok (alg={hdr.get('alg')})")
