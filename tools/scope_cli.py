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
"""ninja scope list | show <name> | add <name> --hosts a,b --notes "..." """
import json
import sys
from pathlib import Path

sys.path.insert(0, TOOLS_ROOT + "/common")
from scopes import list_scopes, load, save, path_for


def main():
    if len(sys.argv) < 2:
        print("usage: ninja scope <list|show|add> ...")
        return 2
    cmd = sys.argv[1]
    if cmd == "list":
        scopes = list_scopes()
        if not scopes:
            print("[!] no scopes in /root/tools/config/scopes/")
            return 1
        for s in scopes:
            print(s)
        return 0
    if cmd == "show":
        if len(sys.argv) < 3:
            print("usage: ninja scope show <name>")
            return 2
        try:
            print(json.dumps(load(sys.argv[2]), indent=2))
        except Exception as e:
            print(f"[!] {e}")
            return 1
        return 0
    if cmd == "add":
        if len(sys.argv) < 3:
            print('usage: ninja scope add <name> --hosts h1,h2 --notes "auth ref"')
            return 2
        name = sys.argv[2]
        hosts, notes = [], ""
        i = 3
        while i < len(sys.argv):
            if sys.argv[i] == "--hosts" and i + 1 < len(sys.argv):
                hosts = [h.strip() for h in sys.argv[i + 1].split(",") if h.strip()]
                i += 2
            elif sys.argv[i] == "--notes" and i + 1 < len(sys.argv):
                notes = sys.argv[i + 1]
                i += 2
            else:
                i += 1
        data = {"allowed_hosts": hosts, "denied_hosts": [], "ports": [80, 443],
                "stealth": {"min_delay_sec": 0.5, "max_delay_sec": 1.2,
                            "user_agent": "Mozilla/5.0 (Linux; Android 15) NinjaAudit/1.0"},
                "notes": notes}
        try:
            p = save(name, data)
            print(f"[*] saved scope {name} -> {p}")
        except Exception as e:
            print(f"[!] {e}")
            return 1
        return 0
    print(f"unknown scope command: {cmd}")
    return 2


if __name__ == "__main__":
    sys.exit(main())
