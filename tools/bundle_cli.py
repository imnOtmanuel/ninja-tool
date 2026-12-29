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
"""ninja bundle <target> — snapshot SPA JS bundles, diff vs previous snapshot.
   ninja bundle --show <target> — print last snapshot summary."""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, TOOLS_ROOT + "/common")
from bundle_diff import take_snapshot, diff, save_snapshot, load_last, key_for


def main():
    ap = argparse.ArgumentParser(prog="ninja bundle")
    ap.add_argument("target", nargs="?", help="target URL")
    ap.add_argument("--show", action="store_true", help="show last snapshot")
    args = ap.parse_args()
    if not args.target:
        ap.print_help()
        return 2
    key = key_for(args.target)
    if args.show:
        prev = load_last(key)
        if not prev:
            print(f"[!] no snapshot for {key}")
            return 1
        print(json.dumps(prev, indent=2))
        return 0
    snap = take_snapshot(args.target)
    if not snap or not snap.get("bundles"):
        print(f"[!] no bundles fetched for {args.target}")
        return 1
    prev = load_last(key)
    d = diff(prev, snap)
    save_snapshot(key, snap)
    print(f"[*] snapshot saved: {key}  bundles={len(snap['bundles'])}  "
          f"routes={len(snap['routes'])}  taint={len(snap['taint'])}")
    if prev is None:
        print("[*] first snapshot — no diff")
        return 0
    for k in ("added_routes", "removed_routes", "added_taint",
              "removed_taint", "bundles_changed"):
        vals = d.get(k) or []
        if vals:
            print(f"  {k}: {len(vals)}")
            for v in vals[:10]:
                print(f"    {v}")
    if not any(d.get(k) for k in ("added_routes", "removed_routes",
                                   "added_taint", "removed_taint",
                                   "bundles_changed")):
        print("  no changes since last snapshot")
    return 0


if __name__ == "__main__":
    sys.exit(main())
