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
"""ninja path <run_dir> — build the exposure graph from a run's feed."""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, TOOLS_ROOT + "/common")
from attack_path import build_graph, render_tree, render_html


def main():
    ap = argparse.ArgumentParser(prog="ninja path")
    ap.add_argument("run_dir", help="run directory containing ninja_feed.jsonl")
    args = ap.parse_args()
    run_dir = Path(args.run_dir)
    feed = run_dir / "ninja_feed.jsonl"
    if not feed.exists():
        print(f"[!] no ninja_feed.jsonl in {run_dir}")
        return 2
    rows = []
    for line in feed.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        if line:
            try:
                rows.append(json.loads(line))
            except Exception:
                pass
    graph = build_graph(rows)
    out = run_dir / "attack_path.json"
    out.write_text(json.dumps(graph, indent=2), encoding="utf-8")
    html_out = run_dir / "attack_path.html"
    html_out.write_text(render_html(graph), encoding="utf-8")
    print(render_tree(graph))
    print(f"\n[*] written: {out}")
    print(f"[*] written: {html_out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
