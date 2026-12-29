"""Import mitmproxy flow summaries (JSONL) into the feed."""
import json
from datetime import datetime, timezone
from pathlib import Path


def parse_flows(jsonl_path: Path) -> list:
    out = []
    for line in jsonl_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            f = json.loads(line)
        except Exception:
            continue
        method = f.get("method", "")
        url = f.get("url", "")
        status = f.get("status", 0)
        ts = f.get("ts") or datetime.now(timezone.utc).isoformat()
        if not url:
            continue
        sev = "info"
        if isinstance(status, int) and status >= 500:
            sev = "low"
        out.append({
            "ts": ts, "tool": "mitm", "target": url, "severity": sev,
            "finding": f"{method} {url} -> {status}",
            "raw_ref": f.get("path", url),
        })
    return out


def import_flows(jsonl_path: Path, feed_path: Path) -> int:
    recs = parse_flows(jsonl_path)
    if not recs:
        return 0
    feed_path.parent.mkdir(parents=True, exist_ok=True)
    with feed_path.open("a", encoding="utf-8") as f:
        for r in recs:
            f.write(json.dumps(r) + "\n")
    return len(recs)


def find_flows() -> Path | None:
    for base in (Path("/sdcard"), Path("/data/data/com.termux/files/home")):
        p = base / "mitm_flows.jsonl"
        if p.exists():
            return p
    return None
