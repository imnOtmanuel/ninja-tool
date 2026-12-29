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
import shutil
import sys
from pathlib import Path


def verify_sidecar(enc_path: Path) -> bool:
    sidecar = Path(f"{enc_path}.sha256")
    if not sidecar.exists():
        return False
    expected = sidecar.read_text(encoding="utf-8").strip().split()[0].lower()
    actual = hashlib.sha256(enc_path.read_bytes()).hexdigest().lower()
    return expected == actual


def main() -> int:
    parser = argparse.ArgumentParser(description="Prune plaintext runs only after SHA-256 archive verification")
    parser.add_argument("--runs-dir", default=TOOLS_ROOT + "/runs")
    parser.add_argument("--archives-dir", default=TOOLS_ROOT + "/archives")
    parser.add_argument("--keep-latest", type=int, default=1, help="Always keep N newest plaintext runs")
    parser.add_argument("--apply", action="store_true", help="Actually delete verified plaintext folders")
    args = parser.parse_args()

    runs_dir = Path(args.runs_dir)
    archives_dir = Path(args.archives_dir)
    if not runs_dir.exists():
        return 0

    run_folders = sorted([p for p in runs_dir.iterdir() if p.is_dir()], key=lambda p: p.name, reverse=True)
    protected = {p.name for p in run_folders[: args.keep_latest]}

    candidates = []
    skipped = []
    for run in run_folders:
        if run.name in protected:
            skipped.append({"run": run.name, "reason": "protected_latest"})
            continue
        enc_path = archives_dir / f"{run.name}.tar.gz.enc"
        if not enc_path.exists():
            skipped.append({"run": run.name, "reason": "missing_archive"})
            continue
        if not verify_sidecar(enc_path):
            skipped.append({"run": run.name, "reason": "sha256_mismatch_or_missing"})
            continue
        candidates.append(run)
        if args.apply:
            shutil.rmtree(run)

    print(json.dumps({
        "mode": "apply" if args.apply else "dry-run",
        "pruned": [r.name for r in candidates],
        "skipped": skipped,
    }, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
