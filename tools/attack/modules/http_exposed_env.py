"""Exposed .env file with key=value secrets."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from base import AttackModule, Result

class HttpExposedEnv(AttackModule):
    name = "http_exposed_env"; cve = None; severity = "critical"; applies_to = (); kind = "http"
    def check(self, target, session):
        base = target.rstrip("/")
        st, _h, body = session.get(base + "/.env")
        if st == 200 and body and "=" in body and any(k in body for k in ("PASSWORD", "SECRET", "KEY", "TOKEN")):
            return Result(module=self.name, target=target, confirmed=True, severity=self.severity,
                          evidence=".env returned with key=value secrets")
        return Result(module=self.name, target=target, confirmed=False, severity=self.severity,
                      evidence="no exposed .env detected")
