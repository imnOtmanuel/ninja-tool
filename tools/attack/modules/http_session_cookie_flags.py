"""Check Set-Cookie flags on login: HttpOnly, Secure, SameSite."""
import json
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from base import AttackModule, Result

PATHS = ["/api/auth/admin-session/login", "/api/auth/login", "/api/login", "/login"]


class HttpSessionCookieFlags(AttackModule):
    name = "http_session_cookie_flags"
    cve = None
    severity = "medium"
    applies_to = ()
    kind = "http"

    def check(self, target, session):
        base = target.rstrip("/")
        login_path = None
        for p in PATHS:
            url = base + p
            body = json.dumps({"email": "cookie-probe@example.com", "password": "x"}).encode()
            st, h, _ = session.post(url, body=body, headers={"Content-Type": "application/json"})
            if st not in (404, 405) and st != 0:
                login_path = p
                set_cookie = h.get("set-cookie", "")
                break
        else:
            return Result(module=self.name, target=target, confirmed=False,
                          severity=self.severity,
                          evidence="no login endpoint found on common paths")
        if not set_cookie:
            return Result(module=self.name, target=target, confirmed=False,
                          severity=self.severity,
                          evidence=f"login {login_path}: no Set-Cookie on response (token likely in JSON body)")
        low = set_cookie.lower()
        issues = []
        if "httponly" not in low: issues.append("missing HttpOnly")
        if "secure" not in low: issues.append("missing Secure")
        if "samesite" not in low: issues.append("missing SameSite")
        if issues:
            return Result(module=self.name, target=target, confirmed=True,
                          severity=self.severity,
                          evidence=f"login {login_path}: cookie flags weak — {'; '.join(issues)}")
        return Result(module=self.name, target=target, confirmed=False,
                      severity=self.severity,
                      evidence=f"login {login_path}: cookie has HttpOnly + Secure + SameSite")
