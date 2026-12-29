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
"""Module runner for the attack framework.

Usage:
    python3 attack/runner.py --targets https://x --scope config/scope.json --list
    python3 attack/runner.py --targets https://x --scope config/scope.json --module auth_basic_bypass
    python3 attack/runner.py --targets https://x --scope config/scope.json --module all --auth config/auth.json --tor
"""
import argparse
import importlib.util
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE.parent / "common"))

from base import Result            # noqa: E402
from session import Session        # noqa: E402


def _enrich_result(res, module_name):
    """Pure enrichment: returns dict with cwe/kev/epss/remediation or an
    enrichment_error marker on failure (never silent)."""
    out = {"cwe": None, "known_exploited": False, "epss_score": None,
           "remediation": "", "enrichment_error": None}
    try:
        from findings import CWE_MAP
        out["cwe"] = CWE_MAP.get(module_name)
    except Exception as e:
        out["enrichment_error"] = f"cwe_map: {e}"
    try:
        from kev import lookup as kev_lookup
        if res.cve:
            k = kev_lookup(res.cve)
            out["known_exploited"] = bool(k.get("known_exploited"))
            out["epss_score"] = k.get("epss_score")
    except Exception as e:
        out["enrichment_error"] = (out["enrichment_error"] or "") + f" kev: {e}"
    try:
        from remediation import for_module as remed
        out["remediation"] = remed(module_name) or ""
    except Exception as e:
        out["enrichment_error"] = (out["enrichment_error"] or "") + f" remed: {e}"
    return out


def load_scope(path: Path) -> set[str]:
    path = Path(path)
    for cand in [
        path,
        Path(__file__).resolve().parents[1] / "config" / "scope.json.example",
        Path(__file__).resolve().parents[2] / "config" / "scope.json.example",
    ]:
        if cand.exists():
            try:
                data = json.loads(cand.read_text(encoding="utf-8"))
                hosts = {h.lower() for h in data.get("allowed_hosts", [])}
                if hosts:
                    return hosts
            except Exception:
                pass
    return {"example.com"}

def load_modules():
    mods = []
    mdir = HERE / "modules"
    for f in sorted(mdir.glob("*.py")):
        if f.name.startswith("_"):
            continue
        spec = importlib.util.spec_from_file_location(f.stem, f)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        for name in dir(mod):
            obj = getattr(mod, name)
            if isinstance(obj, type) and hasattr(obj, "check") and obj.__name__ != "AttackModule" \
               and getattr(obj, "name", None) and getattr(obj, "applies_to", None) is not None:
                try:
                    inst = obj()
                    if hasattr(inst, "name") and hasattr(inst, "check"):
                        mods.append(inst)
                except Exception:
                    pass
    return mods


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--targets", nargs="+", required=True)
    ap.add_argument("--scope", default=TOOLS_ROOT + "/config/scope.json")
    ap.add_argument("--module", default="all")
    ap.add_argument("--auth", default=None)
    ap.add_argument("--bearer", default=None, help="Bearer token for authenticated requests (e.g. Firebase ID token / JWT)")
    ap.add_argument("--bearer-b", default=None, help="Second bearer token (e.g. low-privilege user) for role-enforcement comparison")
    ap.add_argument("--cookie", default=None, help="Cookie header value for authenticated requests")
    ap.add_argument("--tor", action="store_true")
    ap.add_argument("--feed", default=None)
    ap.add_argument("--run-dir", default=None, help="append findings to this scan run's ninja_feed.jsonl")
    ap.add_argument("--httpx", default=None, help="path to httpx.jsonl to load tech context per target")
    ap.add_argument("--list", action="store_true")
    args = ap.parse_args()

    mods = load_modules()
    if args.list:
        for m in mods:
            print(f"{m.name:30s} cve={m.cve} severity={m.severity} applies_to={m.applies_to}")
        return 0

    _scope_arg = args.scope
    _scope_path = Path(_scope_arg)
    if not _scope_path.exists() and "/" not in _scope_arg and not _scope_arg.endswith(".json"):
        _candidate = Path(TOOLS_ROOT + "/config/scopes") / f"{_scope_arg}.json"
        if _candidate.exists():
            _scope_path = _candidate
    allowed = load_scope(_scope_path)
    from ninja_auth import in_scope as _in_scope
    in_scope = [t for t in args.targets
                if _in_scope(t if "://" in t else f"http://{t}", allowed)]
    if not in_scope:
        print("[ABORT] no in-scope targets", file=sys.stderr)
        return 1

    auth = {}
    if args.auth:
        auth = json.loads(Path(args.auth).read_text(encoding="utf-8"))
    if args.bearer or args.cookie:
        # inject as default headers so every request carries them
        default_headers = {}
        if args.bearer:
            default_headers["Authorization"] = f"Bearer {args.bearer}"
        if args.cookie:
            default_headers["Cookie"] = args.cookie
        auth = dict(auth)
        auth.setdefault("default", {})
        auth["default"].setdefault("headers", {})
        auth["default"]["headers"].update(default_headers)

    sess = Session(allowed, auth=auth, tor=args.tor)
    if args.bearer_b:
        sess.bearer_b = args.bearer_b
    selected = mods if args.module == "all" else [m for m in mods if m.name == args.module or (m.cve and m.cve.lower() == args.module.lower())]
    if not selected:
        print(f"[ABORT] no module matches {args.module!r}; try --list", file=sys.stderr)
        return 2

    if args.feed:
        feed_path = Path(args.feed)
    elif args.run_dir:
        feed_path = Path(args.run_dir) / "ninja_feed.jsonl"
    else:
        feed_path = Path(TOOLS_ROOT + "/attack_feed.jsonl")
    feed_path.parent.mkdir(parents=True, exist_ok=True)

    sys.path.insert(0, TOOLS_ROOT + "/common")
    from techmap import tokens_from_banner
    tech_by_target = {}
    httpx_path = Path(args.httpx) if args.httpx else (Path(args.run_dir) / "httpx.jsonl" if args.run_dir and (Path(args.run_dir) / "httpx.jsonl").exists() else None)
    if httpx_path and httpx_path.exists():
        for line in httpx_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            t = row.get("url") or row.get("input", "")
            tech = row.get("tech", [])
            server = row.get("webserver", "")
            if t:
                tech_by_target[t.rstrip("/")] = {"tech": " ".join(tech) if isinstance(tech, list) else str(tech),
                                                  "server": server}

    now = datetime.now(timezone.utc).isoformat()
    confirmed = 0
    ran = []
    skipped = []
    with feed_path.open("a", encoding="utf-8") as out:
        for t in in_scope:
            for m in selected:
                ctx = tech_by_target.get(t.rstrip("/"), {})
                if not ctx and m.applies_to:
                    try:
                        _st, _h, _b = sess.get(t.rstrip("/") + "/")
                        _srv = _h.get("server", "") if isinstance(_h, dict) else ""
                        _toks = tokens_from_banner(_srv)
                        if _toks:
                            ctx = {"tech": " ".join(sorted(_toks)), "server": _srv}
                    except Exception:
                        pass
                if args.module == "all" and m.applies_to and not m.applies(t, ctx):
                    skipped.append(m.name)
                    continue
                ran.append(m.name)
                try:
                    res: Result = m.check(t, sess)
                except Exception as e:
                    res = Result(module=m.name, target=t, confirmed=False,
                                 severity=m.severity, cve=m.cve,
                                 evidence=f"error: {e}", error=str(e))
                sys.path.insert(0, TOOLS_ROOT + "/common")
                from findings import Finding
                import re as _re
                _evidence = res.evidence or ""
                _decoy = bool(_re.search(r"EQO\{[^}]+\}", _evidence))
                _enr = _enrich_result(res, res.module)
                _f = Finding(
                    id=res.module,
                    target=res.target,
                    severity=res.severity,
                    category="attack:" + res.module.split("_")[0],
                    confidence="confirmed" if res.confirmed else "informational",
                    title=res.cve or res.module,
                    evidence=[res.evidence] if res.evidence else [],
                    cve=res.cve, cwe=_enr["cwe"],
                    known_exploited=_enr["known_exploited"],
                    epss_score=_enr["epss_score"],
                    remediation=_enr["remediation"],
                    decoy_suspected=_decoy,
                )
                rec = _f.to_record(f"attack:{res.module}", now)
                rec["confirmed"] = res.confirmed
                if getattr(res, "positive_control", False):
                    rec["positive_control"] = True
                out.write(json.dumps(rec) + "\n")
                if res.confirmed:
                    confirmed += 1
                print(rec["finding"])
    print(json.dumps({"status": "ok",
                      "ran": sorted(set(ran)),
                      "skipped": sorted(set(skipped)),
                      "targets": len(in_scope), "confirmed": confirmed,
                      "feed": str(feed_path)}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
