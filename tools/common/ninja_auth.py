"""Load auth (headers/cookies) for in-scope hosts only.

File shape (JSON):
{
  "default": {"headers": {"X-API-Key": "..."}, "cookies": "sid=abc"},
  "hosts": {
    "app.example.com": {"headers": {"Authorization": "Bearer ..."}}
  }
}

Auth is NEVER attached to a URL whose host is not in allowed_hosts.
"""
import json
from pathlib import Path
from urllib.parse import urlparse


def load_auth(path: str | None) -> dict:
    if not path:
        return {}
    p = Path(path)
    if not p.exists():
        return {}
    return json.loads(p.read_text(encoding="utf-8"))


def in_scope(url: str, allowed_hosts: set[str]) -> bool:
    host = (urlparse(url).hostname or "").lower()
    return any(host == h.lower() or host.endswith("." + h.lower()) for h in allowed_hosts)


def _pick(auth: dict, host: str) -> dict:
    """Merge default + host-specific auth for host."""
    out = {}
    default = auth.get("default") or {}
    if default.get("headers"):
        out.update(default["headers"])
    if default.get("cookies"):
        out["Cookie"] = default["cookies"]
    hosts = auth.get("hosts") or {}
    for h, cfg in hosts.items():
        if host == h.lower() or host.endswith("." + h.lower()):
            if cfg.get("headers"):
                out.update(cfg["headers"])
            if cfg.get("cookies"):
                out["Cookie"] = cfg["cookies"]
    return out


def auth_headers_for(url: str, auth: dict, allowed_hosts: set[str]) -> dict:
    """Return headers to add for url, or {} if out of scope / no auth."""
    if not auth:
        return {}
    if not in_scope(url, allowed_hosts):
        return {}
    host = (urlparse(url).hostname or "").lower()
    return _pick(auth, host)


def nuclei_header_args(url_or_host: str, auth: dict, allowed_hosts: set[str]) -> list[str]:
    """Return ['-header', 'Name: Value', ...] for nuclei, scoped."""
    probe = url_or_host if "://" in url_or_host else f"http://{url_or_host}"
    headers = auth_headers_for(probe, auth, allowed_hosts)
    args = []
    for k, v in headers.items():
        args.extend(["-header", f"{k}: {v}"])
    return args
