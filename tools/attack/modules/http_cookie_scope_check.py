"""Cookie scope audit: overly broad Domain (e.g. .example.com) or Path=/."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from base import AttackModule, Result

class HttpCookieScopeCheck(AttackModule):
    name = "http_cookie_scope_check"
    cve = None
    severity = "low"
    applies_to = ()
    kind = "http"

    def check(self, target, session):
        base = target.rstrip("/")
        st, h, _ = session.get(base + "/")
        sc = h.get("set-cookie", "")
        if not sc:
            return Result(module=self.name, target=target, confirmed=False,
                          severity=self.severity, evidence="no Set-Cookie on root")
        issues = []
        if "domain=." in sc.lower():
            issues.append("Domain starts with dot (wildcard subdomain scope)")
        if "path=/" in sc.lower() and "domain=" not in sc.lower():
            issues.append("Path=/ on host-only cookie (expected for many apps — check if intentional)")
        if issues:
            return Result(module=self.name, target=target, confirmed=True,
                          severity=self.severity, evidence=f"cookie scope: {'; '.join(issues)} ({sc[:200]})")
        return Result(module=self.name, target=target, confirmed=False,
                      severity=self.severity, evidence=f"cookie scope normal: {sc[:120]}")
