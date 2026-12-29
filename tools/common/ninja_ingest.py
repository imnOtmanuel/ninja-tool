#!/usr/bin/env python3
import argparse
import json
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def normalize_nuclei(line: str) -> dict | None:
    row = json.loads(line)
    info = row.get("info", {})
    return {
        "ts": now_iso(),
        "tool": "nuclei",
        "target": row.get("matched-at") or row.get("host", ""),
        "severity": info.get("severity", "info").lower(),
        "finding": info.get("name") or row.get("template-id", "unknown"),
        "raw_ref": row.get("template-id", ""),
    }


def normalize_httpx(line: str) -> dict | None:
    row = json.loads(line)
    return {
        "ts": now_iso(),
        "tool": "httpx",
        "target": row.get("url") or row.get("input", ""),
        "severity": "info",
        "finding": f"HTTP {row.get('status_code', '?')} | title={row.get('title', '')}",
        "raw_ref": row.get("tech", []),
    }


def normalize_nmap_xml(xml_path: Path) -> list[dict]:
    tree = ET.parse(xml_path)
    root = tree.getroot()
    records = []
    for host in root.findall("host"):
        addr_el = host.find("address")
        target = addr_el.attrib.get("addr", "") if addr_el is not None else ""
        for port in host.findall(".//port"):
            state_el = port.find("state")
            if state_el is None or state_el.attrib.get("state") != "open":
                continue
            svc_el = port.find("service")
            svc_name = svc_el.attrib.get("name", "tcp") if svc_el is not None else "tcp"
            records.append({
                "ts": now_iso(),
                "tool": "nmap",
                "target": f"{target}:{port.attrib.get('portid')}",
                "severity": "info",
                "finding": f"open/{port.attrib.get('protocol', 'tcp')} ({svc_name})",
                "raw_ref": str(xml_path),
            })
    return records


def normalize_pentest(path: Path) -> list[dict]:
    """Read a pentest JSON output file and emit feed records.

    Handles recon_results.json ({"subdomains": [...]}), scan_results.json
    ({"open_ports": [...]}) and enum_results.json ({"findings": [...]}).
    Which shape is detected from keys; no flag needed.
    """
    data = json.loads(path.read_text(encoding="utf-8"))
    records: list[dict] = []
    if "subdomains" in data:
        for s in data.get("subdomains", []):
            records.append({
                "ts": now_iso(), "tool": "recon", "target": s,
                "severity": "info",
                "finding": f"subdomain discovered (crt.sh/hackertarget)",
                "raw_ref": str(path),
            })
    if "open_ports" in data:
        target = data.get("target", "")
        for p in data.get("open_ports", []):
            port = p.get("port", "")
            banner = (p.get("banner") or "").replace("\n", " ")[:80]
            records.append({
                "ts": now_iso(), "tool": "scanner",
                "target": f"{target}:{port}",
                "severity": "info",
                "finding": f"open port {port} {banner}".strip(),
                "raw_ref": str(path),
            })
    if "findings" in data:
        target = data.get("target", "")
        for f in data.get("findings", []):
            port = f.get("port", "")
            product = f.get("product") or ""
            version = f.get("version") or ""
            cves = f.get("cves") or []
            if cves:
                sev = "high"
                names = ", ".join(c.get("id", "") for c in cves[:5] if isinstance(c, dict))
                finding = f"{product} {version} has CVEs: {names}"
            else:
                sev = "info"
                finding = f"{product} {version}".strip() or "service detected"
            records.append({
                "ts": now_iso(), "tool": "cve_lookup",
                "target": f"{target}:{port}" if port else target,
                "severity": sev, "finding": finding,
                "raw_ref": str(path),
            })
    return records


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", required=True, choices=["nuclei", "httpx", "nmap-xml", "pentest"])
    parser.add_argument("--input", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    records: list[dict] = []

    if args.source == "nmap-xml":
        records = normalize_nmap_xml(Path(args.input))
    elif args.source == "pentest":
        records = normalize_pentest(Path(args.input))
    else:
        handler = normalize_nuclei if args.source == "nuclei" else normalize_httpx
        with open(args.input, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                item = handler(line)
                if item:
                    records.append(item)

    with open(out_path, "a", encoding="utf-8") as out:
        for rec in records:
            out.write(json.dumps(rec) + "\n")

    print(json.dumps({"status": "ok", "source": args.source, "count": len(records), "out": str(out_path)}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
