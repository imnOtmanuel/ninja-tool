#!/usr/bin/env python3
"""ninja diff <runA> <runB> — compare two scan runs' report.json findings.

Shows NEW findings (in B not A), RESOLVED findings (in A not B),
and PERSISTING findings (in both).
"""
import json
import sys
from pathlib import Path


def load_run(run_dir: str):
    p = Path(run_dir) / "report.json"
    if not p.exists():
        # maybe given directly
        p = Path(run_dir)
        if not p.exists() or p.suffix != ".json":
            print(f"[!] report.json not found in {run_dir}", file=sys.stderr)
            return None
    return json.loads(p.read_text(encoding="utf-8"))


def key_of(f: dict) -> str:
    return f"{f.get('target','')} || {f.get('finding','')}"


def main():
    if len(sys.argv) < 3:
        print("usage: ninja diff <runA> <runB>")
        return 2
    a = load_run(sys.argv[1])
    b = load_run(sys.argv[2])
    if a is None or b is None:
        return 2
    fa = {key_of(f): f for f in a.get("findings", [])}
    fb = {key_of(f): f for f in b.get("findings", [])}
    new = [fb[k] for k in fb if k not in fa]
    resolved = [fa[k] for k in fa if k not in fb]
    persisting = [fb[k] for k in fb if k in fa]
    print(f"Run A: {sys.argv[1]}  ({a.get('unique_findings',0)} findings)")
    print(f"Run B: {sys.argv[2]}  ({b.get('unique_findings',0)} findings)")
    print(f"\nNEW ({len(new)}):")
    for f in new:
        print(f"  [{f.get('severity','?').upper()}] {f.get('target')} — {f.get('finding')}")
    print(f"\nRESOLVED ({len(resolved)}):")
    for f in resolved:
        print(f"  [{f.get('severity','?').upper()}] {f.get('target')} — {f.get('finding')}")
    print(f"\nPERSISTING ({len(persisting)}):")
    for f in persisting[:30]:
        print(f"  [{f.get('severity','?').upper()}] {f.get('target')} — {f.get('finding')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
