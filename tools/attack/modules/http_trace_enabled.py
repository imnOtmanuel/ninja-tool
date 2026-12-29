"""HTTP TRACE method enabled — misconfiguration check (no CVE claimed)."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from base import AttackModule, Result


class HttpTraceEnabled(AttackModule):
    name = "http_trace_enabled"
    cve = None
    severity = "medium"
    applies_to = ()
    kind = "http"

    def check(self, target: str, session) -> Result:
        base = target.rstrip("/")
        st, hdrs, _ = session.get(base + "/")
        allow = (hdrs.get("allow") or "").upper()
        if "TRACE" in allow:
            return Result(module=self.name, target=target, confirmed=True,
                          severity=self.severity,
                          evidence=f"Allow header lists TRACE: {hdrs.get('allow')}")
        return Result(module=self.name, target=target, confirmed=False,
                      severity=self.severity,
                      evidence=f"TRACE not in Allow ({hdrs.get('allow') or 'no Allow header'})")
