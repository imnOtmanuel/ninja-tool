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
import hashlib
import json
import re
import ssl
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path


def load_scope(allow_domains, scope_file):
    allowed = {d.strip().lower().lstrip("*.") for d in allow_domains if d.strip()}
    if scope_file:
        p = Path(scope_file)
        if p.exists():
            for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
                line = line.strip().lower()
                if not line or line.startswith("#"):
                    continue
                allowed.add(line.lstrip("*."))
    return sorted(allowed)


def in_scope(host, allowed):
    host = (host or "").lower().strip(".")
    return any(host == d or host.endswith("." + d) for d in allowed)


def fetch_text(url, timeout=8):
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "NinjaPassiveAudit/1.0 (+authorized-scope)"},
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = resp.read(262144).decode("utf-8", errors="replace")
        headers = {k.lower(): v for k, v in resp.headers.items()}
        return resp.status, headers, body


def tls_snapshot(host, port=443, timeout=6):
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                return {
                    "protocol": ssock.version(),
                    "cipher": ssock.cipher()[0] if ssock.cipher() else None,
                    "not_after": cert.get("notAfter"),
                    "issuer": cert.get("issuer"),
                }
    except Exception as exc:
        return {"error": str(exc)}


def main():
    ap = argparse.ArgumentParser(description="Ninja strictly passive, allowlist-gated recon")
    ap.add_argument("--targets", required=True, help="URL/host or file of URLs/hosts")
    ap.add_argument("--allow-domain", action="append", default=[], help="Allowed root domain (repeatable)")
    ap.add_argument("--scope-file", default="", help="File containing one allowed domain per line")
    ap.add_argument("--delay", type=float, default=1.0, help="Polite delay between hosts in seconds")
    ap.add_argument("--out-dir", default="", help="Output run directory")
    args = ap.parse_args()

    allowed = load_scope(args.allow_domain, args.scope_file)
    if not allowed:
        raise SystemExit("ERROR: Scope lock required. Pass --allow-domain or --scope-file.")

    raw_targets = []
    tp = Path(args.targets)
    if tp.exists():
        for line in tp.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                raw_targets.append(line)
    else:
        raw_targets.append(args.targets.strip())

    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    out_dir = Path(args.out_dir) if args.out_dir else Path(fTOOLS_ROOT + "/runs/{stamp}_passive")
    out_dir.mkdir(parents=True, exist_ok=True)
    feed_path = out_dir / "ninja_feed.jsonl"

    records = []
    for raw in raw_targets:
        parsed = urllib.parse.urlparse(raw if "://" in raw else f"https://{raw}")
        host = (parsed.hostname or "").lower()
        if not in_scope(host, allowed):
            records.append({
                "type": "scope_reject",
                "target": raw,
                "host": host,
                "allowed": allowed,
            })
            continue

        base = f"{parsed.scheme or 'https'}://{host}"
        entry = {
            "type": "passive_snapshot",
            "host": host,
            "base_url": base,
            "tls": tls_snapshot(host),
            "paths": {},
            "script_refs": [],
        }

        for path in ("/robots.txt", "/.well-known/security.txt", "/"):
            url = base + path
            try:
                status, headers, body = fetch_text(url)
                sec_headers = {
                    h: headers.get(h)
                    for h in (
                        "content-security-policy",
                        "strict-transport-security",
                        "x-frame-options",
                        "x-content-type-options",
                        "referrer-policy",
                        "permissions-policy",
                        "server",
                    )
                    if h in headers
                }
                entry["paths"][path] = {
                    "status": status,
                    "headers": sec_headers,
                    "body_sha256": hashlib.sha256(body.encode("utf-8")).hexdigest(),
                    "bytes": len(body.encode("utf-8")),
                }
                if path == "/":
                    refs = sorted(set(re.findall(r"""(?:src|href)=["']([^"'#?]+)""", body)))
                    entry["script_refs"] = refs[:100]
            except urllib.error.HTTPError as exc:
                entry["paths"][path] = {"status": exc.code, "error": str(exc)}
            except Exception as exc:
                entry["paths"][path] = {"error": str(exc)}

        key_src = json.dumps({"host": host, "paths": entry["paths"]}, sort_keys=True)
        entry["dedup_key"] = hashlib.sha256(key_src.encode("utf-8")).hexdigest()
        records.append(entry)
        time.sleep(max(0.0, args.delay))

    with feed_path.open("w", encoding="utf-8") as fh:
        for rec in records:
            fh.write(json.dumps(rec) + "\n")

    report = out_dir / "report.md"
    lines = [f"# Ninja Passive Recon Report ({stamp})", "", f"- Allowed scope: `{', '.join(allowed)}`", f"- Records: `{len(records)}`", ""]
    for rec in records:
        lines.append(f"## {rec.get('host') or rec.get('target')} (`{rec['type']}`)")
        if rec["type"] == "passive_snapshot":
            lines.append(f"- TLS: `{rec['tls'].get('protocol')}` | Cipher: `{rec['tls'].get('cipher')}`")
            for k, v in rec["paths"].items():
                lines.append(f"- `{k}` -> status `{v.get('status')}` bytes `{v.get('bytes', 0)}`")
        lines.append("")
    report.write_text("\n".join(lines), encoding="utf-8")

    print(json.dumps({
        "status": "ok",
        "run_dir": str(out_dir),
        "feed": str(feed_path),
        "report_md": str(report),
        "count": len(records),
    }))


if __name__ == "__main__":
    main()
