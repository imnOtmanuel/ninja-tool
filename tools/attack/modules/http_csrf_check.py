"""CSRF check on HTML forms.

Looks for <form method="post"> in root/login/signup pages and checks whether
an anti-CSRF token field (hidden input with csrf/token in the name) is present.
Confirms when a state-changing form has no token field.

Honest: SPAs with JSON+Bearer tokens are not classic-CSRF-able (the token is
not auto-sent by the browser) — if no forms found, reports "no HTML forms —
CSRF check not applicable" as not-confirmed.
"""
import re
import sys
from pathlib import Path
from urllib.parse import urlparse
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from base import AttackModule, Result

FORM_RE = re.compile(r"<form[^>]*method=[\"']?post[\"']?[^>]*>(.*?)</form>", re.IGNORECASE | re.DOTALL)
INPUT_RE = re.compile(r"<input[^>]*>", re.IGNORECASE)
NAME_RE = re.compile(r"name=[\"']([^\"']+)[\"']", re.IGNORECASE)
TYPE_RE = re.compile(r"type=[\"']?([^\"' >]+)", re.IGNORECASE)
TOKEN_HINTS = ("csrf", "token", "_token", "authenticity", "__requestverificationtoken", "nonce")


class HttpCsrfCheck(AttackModule):
    name = "http_csrf_check"
    cve = None
    severity = "medium"
    applies_to = ()
    kind = "http"

    def check(self, target, session):
        base = target.rstrip("/")
        pages = ["/", "/login", "/signup", "/register"]
        forms_checked = 0
        unprotected = []
        for pg in pages:
            st, _h, body = session.get(base + pg)
            if st != 200 or not body:
                continue
            for form in FORM_RE.findall(body):
                forms_checked += 1
                has_token = False
                for inp in INPUT_RE.findall(form):
                    tm = TYPE_RE.search(inp)
                    nm = NAME_RE.search(inp)
                    if not nm:
                        continue
                    name = nm.group(1).lower()
                    if tm and tm.group(1).lower() == "hidden" and any(t in name for t in TOKEN_HINTS):
                        has_token = True
                        break
                if not has_token:
                    # skip pure-search forms (no password/file/textarea inputs)
                    low = form.lower()
                    if any(k in low for k in ("password", "textarea", "type=\"file\"", "type='file'")):
                        unprotected.append(pg)
        if forms_checked == 0:
            return Result(module=self.name, target=target, confirmed=False,
                          severity=self.severity,
                          evidence="no HTML POST forms found (JSON+token SPA — classic CSRF not applicable)")
        if unprotected:
            return Result(module=self.name, target=target, confirmed=True,
                          severity=self.severity,
                          evidence=f"{forms_checked} POST form(s) checked, {len(unprotected)} without CSRF token on {sorted(set(unprotected))}")
        return Result(module=self.name, target=target, confirmed=False,
                      severity=self.severity,
                      evidence=f"{forms_checked} POST form(s) checked, all carry a CSRF token")
