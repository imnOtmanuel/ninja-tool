"""Scope file loader + validator.
Schema: allowed_hosts (required), denied_hosts (wins over allowed), ports,
rate {requests_per_sec}, stealth, notes.
"""
import json
from pathlib import Path


class ScopeError(Exception):
    pass


def load(path: Path) -> dict:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        raise ScopeError(f"scope: invalid JSON: {e}")
    if not isinstance(data, dict):
        raise ScopeError("scope: top level must be an object")
    allowed = data.get("allowed_hosts")
    if not isinstance(allowed, list) or not allowed:
        raise ScopeError("scope: allowed_hosts must be a non-empty list")
    data.setdefault("denied_hosts", [])
    data.setdefault("stealth", {})
    data.setdefault("rate", {"requests_per_sec": 2.0})
    return data


def host_in_scope(host: str, scope: dict) -> bool:
    host = host.lower().rstrip(".")
    if not host:
        return False
    for d in scope.get("denied_hosts") or []:
        d = d.lower().rstrip(".")
        if host == d or host.endswith("." + d):
            return False
    for a in scope.get("allowed_hosts") or []:
        a = a.lower().rstrip(".")
        if host == a or host.endswith("." + a):
            return True
    return False


def url_in_scope(url: str, scope: dict) -> bool:
    from urllib.parse import urlparse
    return host_in_scope((urlparse(url).hostname or ""), scope)


def parse_ports(spec) -> list[int]:
    if isinstance(spec, list):
        return sorted(set(int(p) for p in spec))
    if isinstance(spec, str):
        out = set()
        for part in spec.split(","):
            part = part.strip()
            if "-" in part:
                a, b = part.split("-", 1)
                out.update(range(int(a), int(b) + 1))
            elif part:
                out.add(int(part))
        return sorted(out)
    raise ScopeError(f"scope: bad ports spec: {spec!r}")


def port_allowed(port: int, scope: dict) -> bool:
    cap = scope.get("ports")
    if not cap:
        return True
    return port in set(parse_ports(cap))
