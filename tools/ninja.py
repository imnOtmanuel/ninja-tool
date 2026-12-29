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
"""Unified entrypoint: ninja <subcommand> [args...]"""
import subprocess
import sys
from pathlib import Path

TOOLS = Path(TOOLS_ROOT + "")
SUB = {
    "recon":   [sys.executable, str(TOOLS / "ninja_scan.py")],
    "attack":  [sys.executable, str(TOOLS / "attack" / "runner.py")],
    "pentest": [sys.executable, str(TOOLS / "modules" / "pentest" / "report.py")],
    "verify":  [sys.executable, str(TOOLS / "verify.py")],
    "proxy":   [sys.executable, str(TOOLS / "common" / "proxy_cli.py")],
    "lab":     [sys.executable, str(TOOLS / "lab.py")],
    "diff":    [sys.executable, str(TOOLS / "diff.py")],
    "nmap":    [sys.executable, str(TOOLS / "nmap_cli.py")],
    "mitm":    [sys.executable, str(TOOLS / "mitm_cli.py")],
    "history": [sys.executable, str(TOOLS / "history_cli.py")],
    "scope":   [sys.executable, str(TOOLS / "scope_cli.py")],
    "flow":    [sys.executable, str(TOOLS / "flow_cli.py")],
    "bundle":  [sys.executable, str(TOOLS / "bundle_cli.py")],
    "path":    [sys.executable, str(TOOLS / "path_cli.py")],
}


def main():
    if len(sys.argv) < 2 or sys.argv[1] in ("-h", "--help"):
        print("usage: ninja <recon|attack|pentest|verify|proxy|lab|diff|nmap|mitm|history|scope|flow|path> [args...]")
        print("  recon   scan pipeline (httpx/nuclei/absorb/deep)")
        print("  attack  attack module framework runner")
        print("  pentest render a client-ready report from an enum_results.json")
        print("  verify  run the tool's self-check")
        print("  proxy   scoped HTTP capture proxy / replay")
        print("  lab     real-vulnerable Apache 2.4.49 + CVE-2021-41773 check")
        print("  diff    compare two scan runs' report.json findings")
        return 0
    sub = sys.argv[1]
    if sub not in SUB:
        print(f"unknown subcommand: {sub}", file=sys.stderr)
        return 2
    return subprocess.call(SUB[sub] + sys.argv[2:])


if __name__ == "__main__":
    sys.exit(main())
