"""Summary of dangerous methods advertised in the Allow header."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from base import AttackModule, Result

DANGEROUS = ("TRACE", "PUT", "DELETE", "PATCH")


class HttpMethodsEnabled(AttackModule):
    name = "http_methods_enabled"
    cve = None
    severity = "medium"
    applies_to = ()
    kind = "http"

    def check(self, target: str, session) -> Result:
        base = target.rstrip("/")
        st, hdrs, _ = session.get(base + "/")
        allow = (hdrs.get("allow") or "")
        found = [m for m in DANGEROUS if m in allow.upper()]
        if found:
            return Result(module=self.name, target=target, confirmed=True,
                          severity=self.severity,
                          evidence=f"dangerous methods in Allow: {', '.join(found)} ({allow})")
        return Result(module=self.name, target=target, confirmed=False,
                      severity=self.severity,
                      evidence=f"no dangerous methods ({allow or 'no Allow header'})")
