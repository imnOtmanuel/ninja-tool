"""HSTS header audit: max-age, includeSubDomains, preload."""
import re
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from base import AttackModule, Result

class HttpHstsPreloadCheck(AttackModule):
    name = "http_hsts_preload_check"
    cve = None
    severity = "low"
    applies_to = ()
    kind = "http"

    def check(self, target, session):
        base = target.rstrip("/")
        st, h, _ = session.get(base + "/")
        if st == 0:
            return Result(module=self.name, target=target, confirmed=False,
                          severity=self.severity, evidence="target unreachable")
        hsts = h.get("strict-transport-security", "")
        if not hsts:
            return Result(module=self.name, target=target, confirmed=True,
                          severity=self.severity, evidence="no HSTS header")
        m = re.search(r"max-age\s*=\s*(\d+)", hsts)
        age = int(m.group(1)) if m else 0
        issues = []
        if age < 31536000:
            issues.append(f"max-age {age} < 1 year")
        if "includesubdomains" not in hsts.lower():
            issues.append("missing includeSubDomains")
        if "preload" not in hsts.lower():
            issues.append("missing preload")
        if issues:
            return Result(module=self.name, target=target, confirmed=True,
                          severity=self.severity,
                          evidence=f"HSTS weak: {'; '.join(issues)} ({hsts})")
        return Result(module=self.name, target=target, confirmed=False,
                      severity=self.severity, evidence=f"HSTS strong: {hsts}")
