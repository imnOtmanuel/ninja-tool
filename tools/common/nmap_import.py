import json
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
def parse_xml(p):
    out = []
    root = ET.parse(p).getroot()
    for host in root.findall("host"):
        a = host.find("address")
        addr = a.attrib.get("addr", "") if a is not None else ""
        hn = [h.attrib.get("name", "") for h in host.findall("hostnames/hostname")]
        target = hn[0] if hn else addr
        for port in host.findall("ports/port"):
            st = port.find("state")
            if st is None or st.attrib.get("state") != "open": continue
            pid = port.attrib.get("portid", "")
            proto = port.attrib.get("protocol", "tcp")
            svc = port.find("service")
            sn = svc.attrib.get("name", "") if svc is not None else ""
            pr = svc.attrib.get("product", "") if svc is not None else ""
            vr = svc.attrib.get("version", "") if svc is not None else ""
            out.append({"ts": datetime.now(timezone.utc).isoformat(),
                        "tool": "nmap", "target": f"{target}:{pid}",
                        "severity": "info",
                        "finding": f"open/{proto} {sn} {pr} {vr}".strip(),
                        "raw_ref": f"{proto}/{pid}"})
    return out
def import_xml(xml_path, feed_path):
    recs = parse_xml(xml_path)
    if not recs: return 0
    feed_path.parent.mkdir(parents=True, exist_ok=True)
    with feed_path.open("a", encoding="utf-8") as f:
        for r in recs: f.write(json.dumps(r) + "\n")
    return len(recs)
def find_xml():
    for base in (Path("/sdcard"), Path("/data/data/com.termux/files/home")):
        p = base / "nmap_out.xml"
        if p.exists(): return p
    return None
