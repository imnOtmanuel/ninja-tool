# --- portable root bootstrap (NINJA_ROOT env or auto-detect) ---
import os as _os, sys as _sys
from pathlib import Path as _Path


def _ninja_root():
    _e = _os.environ.get("NINJA_ROOT")
    if _e:
        return _Path(_e).resolve()
    _p = _Path(__file__).resolve().parent
    while _p != _p.parent:
        if (_p / "common").is_dir() and (_p / "attack").is_dir():
            return _p
        _p = _p.parent
    return _Path(__file__).resolve().parent


ROOT = _ninja_root()
TOOLS_ROOT = str(ROOT)
if str(ROOT / "common") not in _sys.path:
    _sys.path.insert(0, str(ROOT / "common"))
_EG = _os.environ.get("NINJA_EGRESS")
if not _EG:
    _cand = ROOT.parent / "egress"
    _EG = str(_cand) if (_cand / "egress").is_dir() else EGRESS_ROOT + ""
EGRESS_ROOT = _EG
# --- end bootstrap ---
"""Session wrapper for attack modules: scope check + auth + fetch.

Modules call session.get(url) and get back (status, headers_dict, body_str).
fetch goes through egress.fetch if --tor, otherwise plain urllib. Auth headers
come from auth.json via ninja_auth, scope-gated.
"""
import json
import sys
import urllib.request
import urllib.error
from urllib.parse import urlparse


class Session:
    def __init__(self, allowed_hosts, auth=None, tor=False, timeout=10.0):
        self.allowed = {h.lower() for h in allowed_hosts}
        self.auth = auth or {}
        self.tor = tor
        self.timeout = timeout
        self._route = None
        if tor:
            sys.path.insert(0, EGRESS_ROOT + "")
            from egress.config import load as egress_load
            cfg = egress_load(EGRESS_ROOT + "/egress.toml")
            if not cfg.proxies:
                raise RuntimeError("egress: no proxies configured")
            self._route = cfg.proxies[0]

    def in_scope(self, url: str) -> bool:
        host = (urlparse(url).hostname or "").lower()
        return any(host == h or host.endswith("." + h) for h in self.allowed)

    def _headers(self, url: str, extra: dict | None = None) -> dict:
        sys.path.insert(0, TOOLS_ROOT + "/common")
        from ninja_auth import auth_headers_for
        h = {"User-Agent": "NinjaAttack/1.0"}
        if self.auth:
            h.update(auth_headers_for(url, self.auth, self.allowed))
        if extra:
            h.update(extra)
        return h

    def get_no_redirect(self, url: str, headers: dict | None = None, timeout: float | None = None):
        """GET without following redirects — returns (status, headers, body)."""
        if not self.in_scope(url):
            return 0, {}, ""
        t = timeout or self.timeout
        hdrs = self._headers(url, headers)
        if self.tor:
            return self.get(url, headers=headers, timeout=t)
        class _NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                return None
        opener = urllib.request.build_opener(_NoRedirect())
        req = urllib.request.Request(url, headers=hdrs)
        try:
            with opener.open(req, timeout=t) as resp:
                b = resp.read(262144).decode("utf-8", errors="ignore")
                h = {k.lower(): v for k, v in resp.headers.items()}
                h["status"] = str(resp.status)
                return resp.status, h, b
        except urllib.error.HTTPError as e:
            h = {k.lower(): v for k, v in (e.headers or {}).items()}
            return e.code, h, ""
        except Exception:
            return 0, {}, ""

    def post(self, url: str, body: bytes = b"", headers: dict | None = None, timeout: float | None = None):
        """POST to url with body. Returns (status, headers_dict, body_str)."""
        if not self.in_scope(url):
            return 0, {}, ""
        t = timeout or self.timeout
        hdrs = self._headers(url, headers)
        if self.tor:
            return self.get(url, headers=headers, timeout=t)
        req = urllib.request.Request(url, data=body or b"", headers=hdrs, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=t) as resp:
                b = resp.read(262144).decode("utf-8", errors="ignore")
                h = {k.lower(): v for k, v in resp.headers.items()}
                h["status"] = str(resp.status)
                return resp.status, h, b
        except urllib.error.HTTPError as e:
            try:
                b = e.read(262144).decode("utf-8", errors="ignore")
            except Exception:
                b = ""
            h = {k.lower(): v for k, v in (e.headers or {}).items()}
            return e.code, h, b
        except Exception:
            return 0, {}, ""

    def get(self, url: str, headers: dict | None = None, timeout: float | None = None):
        """Return (status, headers_dict, body_str). Status 0 on failure."""
        if not self.in_scope(url):
            return 0, {}, ""
        t = timeout or self.timeout
        hdrs = self._headers(url, headers)
        if self.tor:
            sys.path.insert(0, EGRESS_ROOT + "")
            from egress.fetch import fetch as egress_fetch
            # egress.fetch does not pass custom headers; use a minimal path
            st, h, body = egress_fetch(url, self._route, timeout=t)
            return st, h, body
        req = urllib.request.Request(url, headers=hdrs)
        try:
            with urllib.request.urlopen(req, timeout=t) as resp:
                body = resp.read(262144).decode("utf-8", errors="ignore")
                h = {k.lower(): v for k, v in resp.headers.items()}
                h["status"] = str(resp.status)
                return resp.status, h, body
        except urllib.error.HTTPError as e:
            h = {k.lower(): v for k, v in (e.headers or {}).items()}
            return e.code, h, ""
        except Exception:
            return 0, {}, ""

    def get_with_bearer(self, url: str, token: str, headers: dict | None = None, timeout: float | None = None):
        """GET with a specific Bearer token (for A/B role comparison)."""
        h = {"Authorization": f"Bearer {token}"}
        if headers:
            h.update(headers)
        # bypass auth merging: raw get via urllib
        import urllib.request, urllib.error
        if not self.in_scope(url):
            return 0, {}, ""
        t = timeout or self.timeout
        hdrs = {"User-Agent": "NinjaAttack/1.0"}
        hdrs.update(h)
        req = urllib.request.Request(url, headers=hdrs)
        try:
            with urllib.request.urlopen(req, timeout=t) as resp:
                b = resp.read(262144).decode("utf-8", errors="ignore")
                return resp.status, {k.lower(): v for k, v in resp.headers.items()}, b
        except urllib.error.HTTPError as e:
            try:
                b = e.read(262144).decode("utf-8", errors="ignore")
            except Exception:
                b = ""
            return e.code, {}, b
        except Exception:
            return 0, {}, ""
