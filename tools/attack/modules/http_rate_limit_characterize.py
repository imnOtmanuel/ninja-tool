"""Rate-limit characterization (bounded login probe).

Runs a bounded sequence of wrong-credential login POSTs (max 8) to describe the
limiter: ratelimit-limit / ratelimit-policy header values, the attempt number
where 429 first appears, retry-after, and whether rotating X-Forwarded-For
changes the counter (XFF trust).

Non-destructive: wrong credentials only, bounded attempts. This does consume
the target's rate budget — it is a characterization, not a brute force.
"""
import json
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from base import AttackModule, Result

PATHS = ["/api/auth/admin-session/login", "/api/auth/login", "/api/login", "/login"]
MAX_ATTEMPTS = 8
SAME_IP_ATTEMPTS = 4


class HttpRateLimitCharacterize(AttackModule):
    name = "http_rate_limit_characterize"
    cve = None
    severity = "info"
    applies_to = ()
    kind = "http"

    def _post(self, session, url, email):
        body = json.dumps({"email": email, "password": "wrongpass-characterize"}).encode()
        return session.post(url, body=body, headers={"Content-Type": "application/json"})

    def check(self, target, session):
        base = target.rstrip("/")
        login_path = None
        for p in PATHS:
            st, _h, _b = self._post(session, base + p, "characterize-probe@example.com")
            if st not in (404, 405) and st != 0:
                login_path = p
                break
        if not login_path:
            return Result(module=self.name, target=target, confirmed=False,
                          severity=self.severity,
                          evidence="no login endpoint found on common paths")
        url = base + login_path

        limit_hdr = policy_hdr = None
        first_429 = None
        retry_after = None
        remaining_trace = []
        xff_reset = None

        for i in range(1, SAME_IP_ATTEMPTS + 1):
            st, h, _b = self._post(session, url, "characterize-probe@example.com")
            limit_hdr = limit_hdr or h.get("ratelimit-limit")
            policy_hdr = policy_hdr or h.get("ratelimit-policy")
            remaining_trace.append(h.get("ratelimit-remaining"))
            if st == 429 and first_429 is None:
                first_429 = i
                retry_after = h.get("retry-after")
                break

        if first_429 is None:
            # try 2 more with rotating X-Forwarded-For to test XFF trust
            rems_before = remaining_trace[-1]
            for j in range(SAME_IP_ATTEMPTS + 1, min(MAX_ATTEMPTS, SAME_IP_ATTEMPTS + 3) + 1):
                body = json.dumps({"email": "characterize-probe@example.com",
                                   "password": "wrongpass-characterize"}).encode()
                st, h, _b = session.post(
                    url, body=body,
                    headers={"Content-Type": "application/json",
                             "X-Forwarded-For": f"198.51.100.{j}",
                             "X-Real-IP": f"198.51.100.{j}"})
                rem = h.get("ratelimit-remaining")
                remaining_trace.append(rem)
                if rem is not None and rems_before is not None and rem > rems_before:
                    xff_reset = True
                if st == 429 and first_429 is None:
                    first_429 = j
                    retry_after = h.get("retry-after")

        parts = [f"login {login_path}"]
        if limit_hdr:
            parts.append(f"ratelimit-limit={limit_hdr}")
        if policy_hdr:
            parts.append(f"ratelimit-policy={policy_hdr}")
        if first_429:
            parts.append(f"429 at attempt {first_429}")
            if retry_after:
                parts.append(f"retry-after={retry_after}")
        else:
            parts.append(f"no 429 within {len(remaining_trace)} attempts")
        parts.append(f"remaining trace={remaining_trace}")
        if xff_reset:
            parts.append("XFF rotation RESET the counter — possible bypass")
        elif xff_reset is False:
            parts.append("XFF rotation did not reset the counter")

        # positive control when a limiter is actually observed (headers or 429)
        pc = bool(limit_hdr or policy_hdr or first_429)
        return Result(module=self.name, target=target, confirmed=pc,
                      severity=self.severity, evidence="; ".join(parts),
                      positive_control=pc)
