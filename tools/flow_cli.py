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
"""ninja flow — run a config-driven business-logic flow.

Subcommands:
  ninja flow run <flow.json> [--feed <feed.jsonl>]
  ninja login <login.json> --name <session_name>
"""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, TOOLS_ROOT + "/common")
from flow_runner import run_flow
from login_flow import login_and_store
from session_store import list_sessions, load, remove


def cmd_login(args):
    p = Path(args.config)
    if not p.exists():
        print(f"[!] login config not found: {p}")
        return 2
    cfg = json.loads(p.read_text(encoding="utf-8"))
    res = login_and_store(
        name=args.name,
        target=cfg["target"],
        path=cfg["login"]["path"],
        body=cfg["login"]["body"],
        token_field=cfg["login"].get("token_field", "token"),
        extra_headers=cfg["login"].get("headers"),
    )
    return 0 if res.get("ok") else 1


def cmd_run(args):
    p = Path(args.flow)
    if not p.exists():
        print(f"[!] flow config not found: {p}")
        return 2
    flow = json.loads(p.read_text(encoding="utf-8"))
    feed = Path(args.feed) if args.feed else Path(TOOLS_ROOT + "/feed.jsonl")
    results = run_flow(flow, feed_path=feed)
    passed = sum(1 for r in results if r.get("ok"))
    failed = [r for r in results if not r.get("ok") and not r.get("skipped")]
    print(f"[*] flow '{flow.get('name','flow')}': {passed}/{len(results)} steps passed")
    for r in results:
        mark = "PASS" if r.get("ok") else ("SKIP" if r.get("skipped") else "FAIL")
        print(f"  [{mark}] {r.get('name')} — {r.get('method','')} {r.get('url','')} -> {r.get('status')}"
              + (f" | {r.get('reason')}" if r.get("reason") else ""))
    print(f"[*] feed: {feed}")
    return 0 if not failed else 1


def cmd_sessions(args):
    sessions = list_sessions()
    if not sessions:
        print("[!] no sessions stored")
        return 1
    for s in sessions:
        rec = load(s) or {}
        print(f"{s:20s} target={rec.get('target','')} created={rec.get('created','')}")
    return 0


def main():
    ap = argparse.ArgumentParser(prog="ninja flow")
    sub = ap.add_subparsers(dest="cmd", required=True)

    l = sub.add_parser("login", help="log in and store a session token")
    l.add_argument("config", help="login config JSON")
    l.add_argument("--name", required=True, help="session name (e.g. admin, nonadmin)")
    l.set_defaults(func=cmd_login)

    r = sub.add_parser("run", help="run a flow JSON")
    r.add_argument("flow", help="flow JSON")
    r.add_argument("--feed", default=None)
    r.set_defaults(func=cmd_run)

    s = sub.add_parser("sessions", help="list stored sessions")
    s.set_defaults(func=cmd_sessions)

    args = ap.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
