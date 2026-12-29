"""Detect app-layer rate limiting on a login endpoint.

Sends up to 6 dummy POSTs (bounded) and looks for 429 responses or
ratelimit-* headers. Non-destructive — wrong credentials only.
"""
import json
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from base import AttackModule, Result

# Accepts --login-path or falls back to common login endpoints
PATHS = ["/api/auth/admin-session/login", "/api/auth/login", "/api/login", "/login"]


class HttpLoginRateLimit(AttackModule):
    name = "http_login_rate_limit"
    cve = None
    severity = "medium"
    applies_to = ()
    kind = "http"

    def check(self, target, session):
        base = target.rstrip("/")
        # find the login endpoint: try one POST on each, stop at first non-404
        login_path = None
        for p in PATHS:
            url = base + p
            body = json.dumps({"email": "ratelimit-probe@example.com", "password": "x"}).encode()
            st, h, _ = session.post(url, body=body, headers={"Content-Type": "application/json"})
            if st not in (404, 405) and st != 0:
                login_path = p
                break
        if not login_path:
            return Result(module=self.name, target=target, confirmed=False,
                          severity=self.severity,
                          evidence="no login endpoint found on common paths")

        url = base + login_path
        body = json.dumps({"email": "ratelimit-probe@example.com", "password": "x"}).encode()
        rate_headers = {}
        limited_at = None
        for i in range(1, 7):
            st, h, _ = session.post(url, body=body, headers={"Content-Type": "application/json"})
            for k in ("ratelimit-limit", "ratelimit-policy", "ratelimit-remaining", "retry-after"):
                if k in h and k not in rate_headers:
                    rate_headers[k] = h[k]
            if st == 429:
                limited_at = i
                break
        if limited_at or rate_headers:
            ev = f"login {login_path}: limited at attempt {limited_at}" if limited_at else f"login {login_path}"
            if rate_headers:
                ev += f"; headers: {rate_headers}"
            return Result(module=self.name, target=target, confirmed=True,
                          severity=self.severity, evidence=ev, positive_control=True)
        return Result(module=self.name, target=target, confirmed=False,
                      severity=self.severity,
                      evidence=f"login {login_path}: no rate-limit headers or 429 in 6 attempts")
