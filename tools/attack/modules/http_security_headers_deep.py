"""Deep security headers audit on the root response."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from base import AttackModule, Result


class HttpSecurityHeadersDeep(AttackModule):
    name = "http_security_headers_deep"
    cve = None
    severity = "medium"
    applies_to = ()
    kind = "http"

    def check(self, target, session):
        base = target.rstrip("/")
        st, h, _ = session.get(base + "/")
        if st == 0:
            return Result(module=self.name, target=target, confirmed=False,
                          severity=self.severity, evidence="target unreachable")
        issues = []
        required = {
            "strict-transport-security": "HSTS",
            "content-security-policy": "CSP",
            "x-content-type-options": "X-Content-Type-Options",
            "x-frame-options": "X-Frame-Options",
            "referrer-policy": "Referrer-Policy",
            "permissions-policy": "Permissions-Policy",
        }
        for k, label in required.items():
            if k not in h:
                issues.append(f"missing {label}")
        csp = h.get("content-security-policy", "")
        if "unsafe-inline" in csp:
            issues.append("CSP allows unsafe-inline")
        if "*" in csp and "script-src" in csp:
            issues.append("CSP script-src uses wildcard *")
        hsts = h.get("strict-transport-security", "")
        if hsts and "preload" not in hsts:
            issues.append("HSTS without preload")
        if issues:
            return Result(module=self.name, target=target, confirmed=True,
                          severity=self.severity,
                          evidence="; ".join(issues))
        return Result(module=self.name, target=target, confirmed=False,
                      severity=self.severity, evidence="all required headers present, CSP clean")
