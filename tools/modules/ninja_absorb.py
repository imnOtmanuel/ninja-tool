#!/usr/bin/env python3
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
import argparse
import json
import random
import re
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urljoin, urlparse

ROUTE_RE = re.compile(
    r"""(?i)(?:["'`])((?:/api/[a-zA-Z0-9_./-]+|/v[1-9]/[a-zA-Z0-9_./-]+|[a-zA-Z0-9_./-]+\.js(?:\?[^"'`\s]*)?))"""
)
REQUIRED_HEADERS = (
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
)


def load_scope(scope_path: Path) -> set[str]:
    data = json.loads(scope_path.read_text(encoding="utf-8"))
    return {h.lower() for h in data.get("allowed_hosts", [])}


def load_stealth(scope_path: Path) -> tuple[float, float]:
    data = json.loads(scope_path.read_text(encoding="utf-8"))
    st = data.get("stealth", {})
    lo = float(st.get("min_delay_sec", 0.0))
    hi = float(st.get("max_delay_sec", 0.0))
    return (lo, max(lo, hi))


def in_scope(url: str, allowed_hosts: set[str]) -> bool:
    host = (urlparse(url).hostname or "").lower()
    return any(host == h or host.endswith("." + h) for h in allowed_hosts)


_TOR_FETCHER = None
_AUTH = {}
_ALLOWED = set()


def fetch_response(url: str, timeout: float = 5.0) -> tuple[dict[str, str], str]:
    sys.path.insert(0, TOOLS_ROOT + "/common")
    from ninja_auth import auth_headers_for
    extra = auth_headers_for(url, _AUTH, _ALLOWED) if _AUTH else {}
    if _TOR_FETCHER is not None:
        st, hdrs, body = _TOR_FETCHER(url, timeout)
        if st == 0 or st >= 400:
            return {}, ""
        hdrs["status"] = str(st)
        return hdrs, body
    hdrs = {"User-Agent": "NinjaAbsorb/1.2"}
    hdrs.update(extra)
    req = urllib.request.Request(url, headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status >= 400:
                return {}, ""
            h = {k.lower(): v for k, v in resp.headers.items()}
            h["status"] = str(resp.status)
            body = resp.read(262144).decode("utf-8", errors="ignore")
            return h, body
    except (urllib.error.URLError, TimeoutError, ValueError):
        return {}, ""


def collect_targets(run_dir: Path, allowed_hosts: set[str]) -> list[str]:
    targets = set()
    feed_path = run_dir / "ninja_feed.jsonl"
    if feed_path.exists():
        for line in feed_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            t = row.get("target", "")
            if t.startswith(("http://", "https://")) and in_scope(t, allowed_hosts):
                targets.add(t.rstrip("/"))
    return sorted(targets)


def main() -> int:
    parser = argparse.ArgumentParser(description="Header hygiene and passive endpoint absorption")
    parser.add_argument("--run-dir", required=True)
    parser.add_argument("--scope", default=TOOLS_ROOT + "/config/scope.json")
    parser.add_argument("--tor", action="store_true", help="route fetches through egress/Tor")
    parser.add_argument("--auth", default=None, help="path to auth JSON (headers/cookies, scope-gated)")
    parser.add_argument("--depth", type=int, default=1, help="follow in-scope js/api routes this many levels (default 1)")
    parser.add_argument("--max-fetches", type=int, default=10, help="max follow-up fetches per target (default 10)")
    args = parser.parse_args()

    sys.path.insert(0, TOOLS_ROOT + "/common")
    from ninja_auth import load_auth, auth_headers_for
    auth = load_auth(args.auth) if getattr(args, "auth", None) else {}

    run_dir = Path(args.run_dir)
    allowed_hosts = load_scope(Path(args.scope))
    delay_lo, delay_hi = load_stealth(Path(args.scope))

    def polite():
        if delay_hi > 0:
            time.sleep(random.uniform(delay_lo, delay_hi))
    targets = collect_targets(run_dir, allowed_hosts)
    feed_path = run_dir / "ninja_feed.jsonl"
    existing_keys = set()
    if feed_path.exists():
        for line in feed_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            if not line.strip():
                continue
            try:
                row = json.loads(line)
                if row.get("tool") == "ninja_absorb":
                    existing_keys.add((row.get("target", ""), row.get("finding", "")))
            except json.JSONDecodeError:
                continue

    global _TOR_FETCHER, _AUTH, _ALLOWED
    _AUTH = auth
    _ALLOWED = allowed_hosts
    if args.tor:
        sys.path.insert(0, EGRESS_ROOT + "")
        from egress.config import load as egress_load
        from egress.fetch import fetch as egress_fetch
        _cfg = egress_load(EGRESS_ROOT + "/egress.toml")
        if not _cfg.proxies:
            print("egress: no proxies configured in egress.toml", file=sys.stderr)
            return 2
        _route = _cfg.proxies[0]
        _TOR_FETCHER = lambda url, timeout=5.0: egress_fetch(url, _route, timeout=timeout)
    now = datetime.now(timezone.utc).isoformat()
    records = []
    passive_count = 0
    header_alerts = 0

    for base in targets:
        # 1. Hygiene: missing security headers on root response
        polite()
        headers, html = fetch_response(base + "/")
        if headers:
            missing = [h for h in REQUIRED_HEADERS if h not in headers]
            if missing:
                header_alerts += 1
                records.append({
                    "timestamp": now,
                    "tool": "ninja_absorb",
                    "target": base,
                    "severity": "low",
                    "finding": f"missing_headers: {', '.join(missing)}",
                })

        hints = []
        seen_hints = set()

        # 2. Passive: robots.txt
        polite()
        _, robots = fetch_response(f"{base}/robots.txt")
        if robots:
            for line in robots.splitlines():
                if line.lower().startswith(("allow:", "disallow:", "sitemap:")):
                    val = line.split(":", 1)[1].strip()
                    if val and val != "/":
                        key = ("robots", val)
                        if key not in seen_hints:
                            seen_hints.add(key)
                            hints.append(("robots", val))

        # 3. Passive: sitemap.xml
        polite()
        _, sitemap = fetch_response(f"{base}/sitemap.xml")
        if sitemap:
            for loc in re.findall(r"<loc>(.*?)</loc>", sitemap, flags=re.I):
                loc = loc.strip()
                if in_scope(loc, allowed_hosts):
                    key = ("sitemap", loc)
                    if key not in seen_hints:
                        seen_hints.add(key)
                        hints.append(("sitemap", loc))

        # 4. Passive: JS / API route strings from root HTML
        if html:
            for match in ROUTE_RE.findall(html):
                route = urljoin(base + "/", match)
                if in_scope(route, allowed_hosts):
                    key = ("js_route", route)
                    if key not in seen_hints:
                        seen_hints.add(key)
                        hints.append(("js_route", route))

        for kind, item in hints[:100]:
            passive_count += 1
            records.append({
                "timestamp": now,
                "tool": "ninja_absorb",
                "target": base,
                "severity": "info",
                "finding": f"passive_{kind}: {item}",
            })

        # 5. Deeper absorb: follow in-scope js_route hints one level (bounded)
        if args.depth >= 1:
            followed = 0
            seen_followed = set()
            follow_hints = [it for k, it in hints if k == "js_route"]
            for route in follow_hints:
                if followed >= args.max_fetches:
                    break
                if route in seen_followed:
                    continue
                seen_followed.add(route)
                polite()
                rh, rb = fetch_response(route)
                if not rh and not rb:
                    continue
                followed += 1
                status = rh.get("status", "")
                passive_count += 1
                records.append({
                    "timestamp": now,
                    "tool": "ninja_absorb",
                    "target": route,
                    "severity": "info",
                    "finding": f"passive_js_route_fetch: {status or 'ok'}",
                })
                # if the route itself is HTML, extract routes from it too
                if rb and ("text/html" in (rh.get("content-type", "") or "") or "<html" in rb.lower()[:200]):
                    for match in ROUTE_RE.findall(rb):
                        r2 = urljoin(base + "/", match)
                        if in_scope(r2, allowed_hosts) and r2 not in seen_followed:
                            seen_followed.add(r2)
                            passive_count += 1
                            records.append({
                                "timestamp": now,
                                "tool": "ninja_absorb",
                                "target": r2,
                                "severity": "info",
                                "finding": "passive_js_route_depth2",
                            })

    feed_path.parent.mkdir(parents=True, exist_ok=True)
    if not feed_path.exists():
        feed_path.touch()
    if records:
        with feed_path.open("a", encoding="utf-8") as out:
            for rec in records:
                k = (rec.get("target", ""), rec.get("finding", ""))
                if k not in existing_keys:
                    existing_keys.add(k)
                    out.write(json.dumps(rec) + "\n")

    print(json.dumps({
        "status": "ok",
        "targets": len(targets),
        "header_alerts": header_alerts,
        "passive_hints": passive_count,
    }))
    return 0


if __name__ == "__main__":
    sys.exit(main())
