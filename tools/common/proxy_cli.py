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
import sys
from pathlib import Path

sys.path.insert(0, TOOLS_ROOT + "/common")
from scope import load as load_scope
import proxy


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen", default="127.0.0.1:8888")
    ap.add_argument("--scope", default=TOOLS_ROOT + "/config/scope.json")
    ap.add_argument("--out", default=TOOLS_ROOT + "/runs/proxy.jsonl")
    ap.add_argument("--replay", default=None)
    ap.add_argument("--html", default=None, help="render a capture jsonl into <path>.html and exit")
    args = ap.parse_args()
    scope = load_scope(Path(args.scope))
    if args.html:
        out = proxy.render_html(Path(args.html))
        print(f"[*] written: {out}")
        return 0
    if args.replay:
        return proxy.replay(Path(args.replay), __import__("scope"), scope)
    proxy.serve(args.listen, __import__("scope"), scope, Path(args.out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
