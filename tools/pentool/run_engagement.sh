#!/bin/bash
# run_engagement.sh — runs the full pentest chain for one authorized target
# and seals the output using your existing ninja framework.
#
# Usage:
#   ./run_engagement.sh <target> <ports> "<scope description>" ["<tester name>"]
#
# LEGAL: only run this against a target you have written authorization to test.

set -e

TARGET="$1"
PORTS="$2"
SCOPE="${3:-as authorized in writing}"
TESTER="${4:-Amoh}"

if [ -z "$TARGET" ] || [ -z "$PORTS" ]; then
    echo "Usage: $0 <target> <ports> [\"scope description\"] [\"tester name\"]"
    exit 1
fi

MODDIR="/root/tools/modules/pentest"
RUN="/root/tools/runs/$(date +%Y%m%d_%H%M%S)"
mkdir -p "$RUN"

echo "=== Engagement: $TARGET ==="
echo "Scope : $SCOPE"
echo "Run   : $RUN"
echo ""

echo "[1/3] Scanning..."
python3 "$MODDIR/scanner.py" "$TARGET" --ports "$PORTS" --out "$RUN/scan_results.json"

echo ""
echo "[2/3] Checking CVEs..."
python3 "$MODDIR/cve_lookup.py" "$RUN/scan_results.json" --out "$RUN/enum_results.json"

echo ""
echo "[3/3] Writing report..."
python3 "$MODDIR/report.py" "$RUN/enum_results.json" --out "$RUN/report.md" --tester "$TESTER" --scope "$SCOPE"

echo ""
echo "[+] Writing ninja feed entry..."
python3 -I - "$RUN" "$TARGET" "$SCOPE" "$TESTER" << 'FEEDEOF'
import json, hashlib, sys, pathlib, datetime

run_dir, target, scope, tester = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]

entry = {
    "type": "pentest_report",
    "host": target,
    "scope": scope,
    "tester": tester,
    "run_dir": run_dir,
    "report_path": f"{run_dir}/report.md",
    "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
}
entry["dedup_key"] = hashlib.sha256(
    f"{target}-{run_dir}".encode()
).hexdigest()

feed_path = pathlib.Path(run_dir) / "ninja_feed.jsonl"
with open(feed_path, "a") as f:
    f.write(json.dumps(entry) + "\n")

print(f"[+] Feed entry written to {feed_path}")
FEEDEOF

echo ""
echo "=== Done ==="
echo "Report: $RUN/report.md"
echo ""

read -rp "Seal this run's evidence with ninja now? [y/N]: " SEAL_CHOICE
if [[ "$SEAL_CHOICE" =~ ^[Yy]$ ]]; then
    ninja index "$RUN"
    read -rsp "Passphrase: " NINJA_PASS && echo
    export NINJA_PASS
    ninja seal-run "$RUN"
    ninja manifest
    unset NINJA_PASS
    ninja verify
else
    echo "Skipped sealing. To do it later, run:"
    echo "  ninja index $RUN"
    echo "  read -rsp \"Passphrase: \" NINJA_PASS && echo && export NINJA_PASS"
    echo "  ninja seal-run $RUN"
    echo "  ninja manifest"
    echo "  unset NINJA_PASS"
    echo "  ninja verify"
fi
