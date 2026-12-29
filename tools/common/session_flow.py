"""Form-login session flow: fetch login page, extract CSRF token, POST creds,
carry cookies across requests.

Not a browser: handles the common pattern (hidden input csrf/token in a form,
POST application/x-www-form-urlencoded, cookies set on 200/302). For anything
beyond that (JS-rendered forms, multi-step OAuth), it returns an error instead
of pretending to work.
"""
import http.cookiejar
import re
import urllib.parse
import urllib.request
import urllib.error

CSRF_NAMES = ("csrf", "csrf_token", "_csrf", "csrfmiddlewaretoken",
              "authenticity_token", "__requestverificationtoken", "token")

_INPUT_RE = re.compile(
    r'<input[^>]+type=["\']hidden["\'][^>]*>', re.IGNORECASE)
_NAME_RE = re.compile(r'name=["\']([^"\']+)["\']', re.IGNORECASE)
_VALUE_RE = re.compile(r'value=["\']([^"\']*)["\']', re.IGNORECASE)
_ACTION_RE = re.compile(r'<form[^>]+action=["\']([^"\']*)["\']', re.IGNORECASE)
_USER_FIELD_RE = re.compile(
    r'<input[^>]+(?:name|id)=["\']([^"\']*(?:user|login|email|name)[^"\']*)["\']',
    re.IGNORECASE)
_PASS_FIELD_RE = re.compile(
    r'<input[^>]+type=["\']password["\'][^>]*>', re.IGNORECASE)
_PASS_NAME_RE = re.compile(r'name=["\']([^"\']+)["\']', re.IGNORECASE)


class SessionFlowError(Exception):
    pass


class LoginSession:
    """Holds a cookie jar and the last response from login."""

    def __init__(self, timeout=10.0):
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.jar))
        self.timeout = timeout
        self.last_status = 0

    def get(self, url: str) -> tuple[int, str]:
        req = urllib.request.Request(url, headers={"User-Agent": "NinjaFlow/1.0"})
        try:
            with self.opener.open(req, timeout=self.timeout) as r:
                return r.status, r.read(262144).decode("utf-8", errors="ignore")
        except urllib.error.HTTPError as e:
            return e.code, ""
        except Exception as e:
            raise SessionFlowError(f"GET {url} failed: {e}")

    def _parse_form(self, html: str, page_url: str) -> tuple[str, dict, str, str]:
        """Return (action_url, hidden_fields, user_field, pass_field)."""
        action = ""
        m = _ACTION_RE.search(html)
        if m:
            action = urllib.parse.urljoin(page_url, m.group(1) or "")
        hidden = {}
        for inp in _INPUT_RE.findall(html):
            nm = _NAME_RE.search(inp)
            if not nm:
                continue
            name = nm.group(1)
            vm = _VALUE_RE.search(inp)
            value = vm.group(1) if vm else ""
            if name.lower() in CSRF_NAMES or "csrf" in name.lower() or "token" in name.lower():
                hidden[name] = value
        um = _USER_FIELD_RE.search(html)
        user_field = um.group(1) if um else "username"
        pm = _PASS_FIELD_RE.search(html)
        pass_field = "password"
        if pm:
            pn = _PASS_NAME_RE.search(pm.group(0))
            if pn:
                pass_field = pn.group(1)
        return action or page_url, hidden, user_field, pass_field

    def login(self, login_url: str, username: str, password: str,
              success_marker: str | None = None) -> tuple[bool, str]:
        """POST the login form. Returns (success, evidence).

        success_marker: optional substring that must appear in the post-login
        page when login succeeded (e.g. "logout", "dashboard"). If absent,
        success is inferred from a non-error status + a Set-Cookie being set.
        """
        st0, html = self.get(login_url)
        if st0 == 0:
            return False, "login page unreachable"
        action, hidden, user_field, pass_field = self._parse_form(html, login_url)
        data = dict(hidden)
        data[user_field] = username
        data[pass_field] = password
        body = urllib.parse.urlencode(data).encode()
        req = urllib.request.Request(action, data=body,
                                     headers={"User-Agent": "NinjaFlow/1.0",
                                              "Content-Type": "application/x-www-form-urlencoded"})
        try:
            with self.opener.open(req, timeout=self.timeout) as r:
                final_url = r.geturl()
                final_status = r.status
                final_body = r.read(262144).decode("utf-8", errors="ignore")
        except urllib.error.HTTPError as e:
            return False, f"POST returned {e.code}"
        except Exception as e:
            return False, f"POST failed: {e}"
        self.last_status = final_status
        got_cookie = any(True for _ in self.jar)
        if success_marker:
            if success_marker.lower() in final_body.lower():
                return True, f"marker '{success_marker}' present after POST (status {final_status}, cookie={got_cookie})"
            return False, f"marker '{success_marker}' absent after POST (status {final_status})"
        if final_status == 200 and got_cookie:
            return True, f"POST 200 and cookie set (final url {final_url})"
        return False, f"no success signal (status {final_status}, cookie={got_cookie})"

    def cookie_header(self) -> str:
        return "; ".join(f"{c.name}={c.value}" for c in self.jar)
