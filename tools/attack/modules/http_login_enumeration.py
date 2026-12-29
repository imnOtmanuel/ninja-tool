"""Account enumeration check on a login endpoint.

Compares responses for a clearly nonexistent email vs the admin email with a
wrong password. Different response body / status / length -> enumeration.
"""
import json
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from base import AttackModule, Result

PATHS = ["/api/auth/admin-session/login", "/api/auth/login", "/api/login", "/login"]


class HttpLoginEnumeration(AttackModule):
    name = "http_login_enumeration"
    cve = None
    severity = "medium"
    applies_to = ()
    kind = "http"

    def check(self, target, session):
        base = target.rstrip("/")
        login_path = None
        for p in PATHS:
            url = base + p
            body = json.dumps({"email": "enum-probe-99999@example.com", "password": "wrong"}).encode()
            st, _h, _ = session.post(url, body=body, headers={"Content-Type": "application/json"})
            if st not in (404, 405) and st != 0:
                login_path = p
                break
        if not login_path:
            return Result(module=self.name, target=target, confirmed=False,
                          severity=self.severity,
                          evidence="no login endpoint found on common paths")

        url = base + login_path
        st1, h1, b1 = session.post(url, body=json.dumps({
            "email": "enum-probe-99999@example.com", "password": "wrong"}).encode(),
            headers={"Content-Type": "application/json"})
        # try common admin emails
        admin_email = "admin@azaman.me"
        st2, h2, b2 = session.post(url, body=json.dumps({
            "email": admin_email, "password": "wrong"}).encode(),
            headers={"Content-Type": "application/json"})
        same_status = st1 == st2
        same_body = b1.strip() == b2.strip()
        if same_status and same_body:
            return Result(module=self.name, target=target, confirmed=False,
                          severity=self.severity,
                          evidence="same response for nonexistent email and admin email (no enumeration)")
        return Result(module=self.name, target=target, confirmed=True,
                      severity=self.severity,
                      evidence=f"response differs: nonexistent({st1},{len(b1)}b) vs admin({st2},{len(b2)}b)")
