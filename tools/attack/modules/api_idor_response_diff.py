"""IDOR candidate detector: fetch /resource/<id>, compare with id+1 and id-1.

A candidate is flagged when a neighbour returns 200 with a body that has the
same structural shape (same top-level JSON keys, or same length band) but
different content — the classic "I can see another user's object" sign.
Read-only, no writes. Honest: this flags candidates, not confirmed IDORs.
"""
import json
import re
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from base import AttackModule, Result

from urllib.parse import urlparse, urlunparse

NUM_ID_RE = re.compile(r"(.*/)(\d+)(/?[^/]*)$")


def _path_id(url: str):
    """Return (prefix, id_int, suffix, url_parts) for a URL whose path ends in /<id>."""
    u = urlparse(url.rstrip("/"))
    m = NUM_ID_RE.match(u.path)
    if not m:
        return None
    prefix, id_str, suffix = m.group(1), m.group(2), m.group(3)
    return prefix, int(id_str), suffix, u


def _build(u, prefix, nid, suffix):
    return urlunparse((u.scheme, u.netloc, f"{prefix}{nid}{suffix}", "", "", ""))


def _shape(body: str):
    try:
        obj = json.loads(body)
        if isinstance(obj, dict):
            return ("json", tuple(sorted(obj.keys())))
        if isinstance(obj, list) and obj and isinstance(obj[0], dict):
            return ("json-list", tuple(sorted(obj[0].keys())))
        return ("json-scalar", type(obj).__name__)
    except Exception:
        # heuristic: strip digits to get a rough shape signature
        return ("text", re.sub(r"\d+", "#", body[:200]))


class ApiIdorResponseDiff(AttackModule):
    name = "api_idor_response_diff"
    cve = None
    severity = "high"
    applies_to = ()
    kind = "http"

    def check(self, target, session):
        parsed = _path_id(target)
        if parsed is None:
            return Result(module=self.name, target=target, confirmed=False,
                          severity=self.severity,
                          evidence="no numeric id in target path; pass a URL like /api/items/123")
        prefix, n, suffix, u = parsed
        orig_st, _oh, orig_body = session.get(target)
        if orig_st != 200 or not orig_body:
            return Result(module=self.name, target=target, confirmed=False,
                          severity=self.severity,
                          evidence=f"original URL returned {orig_st}")
        orig_shape = _shape(orig_body)
        for delta in (1, -1):
            nid = n + delta
            if nid <= 0:
                continue
            nurl = _build(u, prefix, nid, suffix)
            st, _h, body = session.get(nurl)
            if st != 200 or not body:
                continue
            if body != orig_body and _shape(body) == orig_shape:
                return Result(module=self.name, target=target, confirmed=True,
                              severity=self.severity,
                              evidence=f"neighbour id {nid} returned 200 with same shape, different content ({len(body)} bytes)")
        return Result(module=self.name, target=target, confirmed=False,
                      severity=self.severity,
                      evidence="neighbour ids returned non-200 or different shape")
