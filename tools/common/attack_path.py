"""Attack-path lite: build an exposure graph from a run's ninja_feed.jsonl.

Nodes: host -> endpoint(path) -> finding. Edges derived strictly from each
record's target/finding. A chain candidate is emitted only when the same host
has BOTH an information-disclosure finding and a CVE finding — evidence-linked.
"""
import json
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

INFO_MARKERS = ("version", "health", "header", "disclosure", "server-header",
                "security.txt", "404")
SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _split_target(target: str):
    t = (target or "").strip()
    if not t:
        return "", ""
    if "://" in t:
        u = urlparse(t)
        return (u.hostname or "").lower(), (u.path or "/")
    host = t.split("/")[0].split(":")[0].lower()
    path = "/" + t.split("/", 1)[1] if "/" in t else ""
    return host, path


def _is_info_disclosure(rec: dict) -> bool:
    f = (rec.get("finding") or "").lower()
    return any(m in f for m in INFO_MARKERS)


def build_graph(rows: list) -> dict:
    hosts = defaultdict(lambda: {"endpoints": set(), "findings": [],
                                 "has_info": False, "has_cve": False})
    for r in rows:
        host, path = _split_target(r.get("target", ""))
        if not host:
            continue
        h = hosts[host]
        if path:
            h["endpoints"].add(path)
        sev = (r.get("severity") or "info").lower()
        h["findings"].append({
            "finding": r.get("finding", ""), "severity": sev,
            "cve": r.get("cve"), "tool": r.get("tool", ""), "path": path,
        })
        if r.get("cve"):
            h["has_cve"] = True
        if _is_info_disclosure(r):
            h["has_info"] = True

    nodes, edges, candidates = [], [], []
    for host, h in sorted(hosts.items()):
        nodes.append({"id": host, "type": "host"})
        for ep in sorted(h["endpoints"]):
            nid = f"{host}{ep}"
            nodes.append({"id": nid, "type": "endpoint"})
            edges.append({"from": host, "to": nid, "rel": "has_endpoint"})
        for f in h["findings"]:
            nid = f"finding:{host}:{(f['cve'] or f['finding'])[:60]}"
            nodes.append({"id": nid, "type": "finding",
                          "severity": f["severity"], "cve": f["cve"]})
            parent = f"{host}{f['path']}" if f["path"] else host
            edges.append({"from": parent, "to": nid, "rel": "reported"})
        if h["has_info"] and h["has_cve"]:
            info_ex = next((x["finding"] for x in h["findings"]
                            if _is_info_disclosure({"finding": x["finding"]})), "")
            cve_ex = next((x for x in h["findings"] if x["cve"]), None)
            if cve_ex:
                candidates.append({
                    "host": host, "pattern": "info-disclosure -> version/CVE",
                    "evidence_info": info_ex[:160],
                    "evidence_cve": f"{cve_ex['cve']} — {cve_ex['finding'][:120]}",
                })
    return {"generated": datetime.now(timezone.utc).isoformat(),
            "hosts": len(hosts), "nodes": nodes, "edges": edges,
            "chain_candidates": candidates}


def render_tree(graph: dict) -> str:
    by_host = defaultdict(list)
    for n in graph["nodes"]:
        if n["type"] == "finding":
            by_host[n["id"].split(":", 2)[1]].append(n)
    lines = [f"Attack-path graph: hosts={graph['hosts']} nodes={len(graph['nodes'])} edges={len(graph['edges'])}"]
    for host in sorted({n["id"] for n in graph["nodes"] if n["type"] == "host"}):
        lines.append(f"  {host}")
        eps = [n["id"] for n in graph["nodes"]
               if n["type"] == "endpoint" and n["id"].startswith(host)]
        for ep in eps[:10]:
            lines.append(f"    endpoint {ep[len(host):] or '/'}")
        fnds = sorted(by_host.get(host, []),
                      key=lambda x: SEV_RANK.get(x.get("severity", "info"), 4))
        for f in fnds[:12]:
            cve = f" [{f['cve']}]" if f.get("cve") else ""
            lines.append(f"    finding [{f.get('severity','info').upper()}]{cve}")
    if graph["chain_candidates"]:
        lines.append("")
        lines.append("Chain candidates (evidence-linked):")
        for c in graph["chain_candidates"]:
            lines.append(f"  {c['host']}: {c['pattern']}")
            lines.append(f"    info: {c['evidence_info']}")
            lines.append(f"    cve:  {c['evidence_cve']}")
    else:
        lines.append("")
        lines.append("Chain candidates: none (no host has both an info-disclosure finding and a CVE finding)")
    return "\n".join(lines)


def render_html(graph: dict) -> str:
    """Single-file HTML with a vanilla-JS force layout of the graph (no deps)."""
    import json as _json
    g = _json.dumps(graph)
    return '''<!doctype html>
<html><head><meta charset="utf-8"><title>Attack path</title>
<style>
body{margin:0;background:#0b0e0c;color:#cfe3df;font-family:system-ui,sans-serif;overflow:hidden}
canvas{display:block}
#hud{position:fixed;top:10px;left:12px;font-size:13px;color:#8aa}
</style></head><body>
<div id="hud"></div>
<canvas id="c"></canvas>
<script>
const g = ''' + g + ''';
const sevColor = {critical:'#ff5a52', high:'#fb923c', medium:'#fbbf24', low:'#86efac', info:'#9ca3af'};
const W = window.innerWidth, H = window.innerHeight;
const cv = document.getElementById('c'); cv.width = W; cv.height = H;
const ctx = cv.getContext('2d');
const nodes = g.nodes.map((n,i)=>({...n, i, x: W/2 + (Math.random()-0.5)*W*0.5, y: H/2 + (Math.random()-0.5)*H*0.5, vx:0, vy:0}));
const idx = {}; nodes.forEach(n=>idx[n.id]=n.i);
const edges = g.edges.map(e=>({s: idx[e.from], t: idx[e.to]})).filter(e=>e.s!==undefined && e.t!==undefined);
let ticks = 0;
function tick(){
  // repulsion
  for(let i=0;i<nodes.length;i++){
    for(let j=i+1;j<nodes.length;j++){
      const a=nodes[i], b=nodes[j];
      let dx=a.x-b.x, dy=a.y-b.y; let d=Math.sqrt(dx*dx+dy*dy)||1;
      const f=1800/(d*d);
      a.vx+=dx/d*f; a.vy+=dy/d*f; b.vx-=dx/d*f; b.vy-=dy/d*f;
    }
  }
  // springs
  for(const e of edges){
    const a=nodes[e.s], b=nodes[e.t];
    let dx=b.x-a.x, dy=b.y-a.y; let d=Math.sqrt(dx*dx+dy*dy)||1;
    const f=(d-70)*0.015;
    a.vx+=dx/d*f; a.vy+=dy/d*f; b.vx-=dx/d*f; b.vy-=dy/d*f;
  }
  // gravity to center
  for(const n of nodes){ n.vx += (W/2-n.x)*0.002; n.vy += (H/2-n.y)*0.002; n.vx*=0.85; n.vy*=0.85; n.x+=n.vx; n.y+=n.vy; }
  draw();
  ticks++;
  if(ticks < 300) requestAnimationFrame(tick);
}
function draw(){
  ctx.clearRect(0,0,W,H);
  ctx.strokeStyle = 'rgba(120,200,180,0.25)'; ctx.lineWidth = 1;
  for(const e of edges){ const a=nodes[e.s], b=nodes[e.t]; ctx.beginPath(); ctx.moveTo(a.x,a.y); ctx.lineTo(b.x,b.y); ctx.stroke(); }
  for(const n of nodes){
    let r=4, col='#9ca3af';
    if(n.type==='host'){ r=14; col='#4ade80'; }
    else if(n.type==='endpoint'){ r=5; col='#93c5fd'; }
    else if(n.type==='finding'){ r=6; col=sevColor[n.severity]||'#9ca3af'; }
    ctx.beginPath(); ctx.arc(n.x,n.y,r,0,Math.PI*2); ctx.fillStyle=col; ctx.fill();
    if(n.type==='host'){ ctx.fillStyle='#cfe'; ctx.font='12px system-ui'; ctx.fillText(n.id, n.x+18, n.y+4); }
  }
}
document.getElementById('hud').textContent = `hosts=${g.hosts} nodes=${g.nodes.length} edges=${g.edges.length} chains=${(g.chain_candidates||[]).length}`;
tick();
</script></body></html>'''
