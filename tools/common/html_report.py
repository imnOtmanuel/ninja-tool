"""Render a run's report.json into a single-file HTML summary."""
import html
import json
from pathlib import Path


def render(run_dir: Path) -> Path:
    data = json.loads((run_dir / "report.json").read_text(encoding="utf-8"))
    findings = data.get("findings", [])
    rows = []
    for f in findings:
        sev = (f.get("severity") or "info").upper()
        evidence = "<br>".join(html.escape(e) for e in (f.get("evidence") or [])[:5])
        rows.append(
            "<tr>"
            f"<td class='sev-{sev.lower()}'>{html.escape(sev)}</td>"
            f"<td>{html.escape(f.get('target',''))}</td>"
            f"<td>{html.escape(f.get('finding',''))}"
            f"<div class='meta'>confidence: {html.escape(f.get('confidence') or '-')} · "
            f"category: {html.escape(f.get('category') or '-')} · "
            f"tools: {html.escape(', '.join(f.get('tools', [])))}</div>"
            f"{('<div class=evidence>' + evidence + '</div>') if evidence else ''}"
            f"</td>"
            "</tr>"
        )
    body = "\n".join(rows) if rows else "<tr><td colspan='3'><em>No findings recorded.</em></td></tr>"
    page = f"""<!doctype html>
<html><head><meta charset="utf-8"><title>Ninja Run Report: {html.escape(data.get('run_dir',''))}</title>
<style>
body{{font-family:system-ui,sans-serif;margin:2rem;background:#fafafa;color:#222}}
h1{{margin:0 0 .5rem}}
.meta{{color:#666;font-size:.85rem;margin-top:.25rem}}
.evidence{{color:#333;font-size:.85rem;margin-top:.25rem}}
table{{border-collapse:collapse;width:100%;margin-top:1rem;background:#fff}}
th,td{{border:1px solid #ddd;padding:.5rem .75rem;text-align:left;vertical-align:top}}
th{{background:#f0f0f0}}
.sev-critical{{color:#a00;font-weight:bold}}
.sev-high{{color:#c40;font-weight:bold}}
.sev-medium{{color:#b80}}
.sev-low{{color:#555}}
.sev-info{{color:#777}}
</style></head><body>
<h1>Ninja Run Report</h1>
<p>Run: <code>{html.escape(data.get('run_dir',''))}</code> · Unique findings: {data.get('unique_findings',0)} · Raw records: {data.get('raw_records',0)}</p>
<p class="meta">Severity: critical {sum(1 for f in findings if (f.get('severity') or '').lower()=='critical')} · high {sum(1 for f in findings if (f.get('severity') or '').lower()=='high')} · medium {sum(1 for f in findings if (f.get('severity') or '').lower()=='medium')} · low {sum(1 for f in findings if (f.get('severity') or '').lower()=='low')} · info {sum(1 for f in findings if (f.get('severity') or '').lower()=='info')}</p>
<table><thead><tr><th>Severity</th><th>Target</th><th>Finding</th></tr></thead>
<tbody>
{body}
</tbody></table>
</body></html>"""
    out = run_dir / "report.html"
    out.write_text(page, encoding="utf-8")
    return out
