"""HTTP PUT method enabled — misconfiguration check (no CVE claimed)."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from base import AttackModule, Result


class HttpPutEnabled(AttackModule):
    name = "http_put_enabled"
    cve = None
    severity = "medium"
    applies_to = ()
    kind = "http"

    def check(self, target: str, session) -> Result:
        base = target.rstrip("/")
        st, hdrs, _ = session.get(base + "/")
        allow = (hdrs.get("allow") or "").upper()
        if "PUT" in allow:
            return Result(module=self.name, target=target, confirmed=True,
                          severity=self.severity,
                          evidence=f"Allow header lists PUT: {hdrs.get('allow')}")
        return Result(module=self.name, target=target, confirmed=False,
                      severity=self.severity,
                      evidence=f"PUT not in Allow ({hdrs.get('allow') or 'no Allow header'})")
