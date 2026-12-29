"""One-command self-check: unit tests + live probe through configured route."""
import subprocess
import sys

def run(cmd):
    p = subprocess.run(cmd, capture_output=True, text=True)
    ok = p.returncode == 0
    print(f"[{'PASS' if ok else 'FAIL'}] {' '.join(cmd)}")
    if not ok:
        print(p.stdout[-500:])
        print(p.stderr[-500:])
    return ok

def main():
    results = []
    results.append(run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-q"]))
    results.append(run([sys.executable, "-m", "egress", "probe", "example.com"]))
    results.append(run([sys.executable, "-m", "egress", "batch", "example.com", "--workers", "1"]))
    print(f"\n{sum(results)}/{len(results)} checks passed")
    return 0 if all(results) else 1

if __name__ == "__main__":
    sys.exit(main())
