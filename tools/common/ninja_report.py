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
"""Ninja report: md/json/html with Positive controls, Priority Order, structured findings."""
import argparse
import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def load_feed(feed_path: Path) -> list:
    rows = []
    for line in feed_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return rows


def _render_finding_detail(r: dict) -> list:
    out = []
    if r.get("decoy_suspected"):
        out.append("    - ⚠ decoy_suspected: true (verify before trusting)")
    if r.get("confidence"):
        out.append(f"    - confidence: {r['confidence']}")
    if r.get("category"):
        out.append(f"    - category: {r['category']}")
    if r.get("cwe"):
        out.append(f"    - cwe: {r['cwe']}")
    if r.get("cve"):
        out.append(f"    - cve: {r['cve']}")
    if r.get("known_exploited"):
        out.append("    - known_exploited: true (CISA KEV)")
    if r.get("epss_score") is not None:
        out.append(f"    - epss_score: {r['epss_score']}")
    for ev in (r.get("evidence") or [])[:5]:
        out.append(f"    - evidence: {ev}")
    if r.get("remediation"):
        out.append(f"    - remediation: {r['remediation']}")
    for ref in (r.get("references") or [])[:5]:
        out.append(f"    - ref: {ref}")
    return out


def _positive_control_lines(entries) -> list:
    out = []
    seen = set()
    for r in entries:
        if not r.get("positive_control"):
            continue
        k = (r.get("target"), r.get("finding"))
        if k in seen:
            continue
        seen.add(k)
        out.append(f"- ✅ {r.get('target')} — {r.get('finding')}")
    if not out:
        return []
    return ["## Positive controls", ""] + out + [""]


def _priority_lines(ranked) -> list:
    try:
        sys.path.insert(0, TOOLS_ROOT + "/common")
        from correlate import correlate as _correlate
        corr = _correlate(ranked)
        prio = corr.get("priority", [])
        lines = ["## Priority Order", ""]
        for i, it in enumerate(prio[:20], 1):
            kev = " [KEV]" if it.get("known_exploited") else ""
            epss = f" [EPSS {it.get('epss_score')}]" if it.get("epss_score") is not None else ""
            conf = (it.get("confidence") or "").lower()
            unconf = " [unconfirmed]" if conf in ("informational", "unconfirmed") else ""
            lines.append(
                f"{i}. [{str(it.get('severity', 'info')).upper()}] {it.get('target')} — "
                f"{it.get('finding')}{kev}{epss}{unconf}"
            )
        lines.append("")
        return lines
    except Exception:
        lines = ["## Priority Order", ""]
        for i, it in enumerate(ranked[:20], 1):
            lines.append(f"{i}. [{str(it.get('severity', 'info')).upper()}] {it.get('target')} — {it.get('finding')}")
        lines.append("")
        return lines


def main() -> int:
    parser = argparse.ArgumentParser(description="Deduplicate and summarize ninja_feed.jsonl")
    parser.add_argument("--run-dir", required=True)
    parser.add_argument("--scope", default=None, help="scope name or path for notes")
    args = parser.parse_args()

    run_dir = Path(args.run_dir)
    feed_path = run_dir / "ninja_feed.jsonl"
    if not feed_path.exists():
        feed_path.parent.mkdir(parents=True, exist_ok=True)
        feed_path.touch()

    rows = load_feed(feed_path)
    tool_counts = Counter(r.get("tool", "unknown") for r in rows)

    grouped = {}
    for r in rows:
        target = r.get("target", "")
        finding = r.get("finding", "")
        sev = (r.get("severity") or "info").lower()
        _pc = r.get("positive_control") or (r.get("id") == "http_login_rate_limit")
        key = (target, finding if not _pc else f"positive_control:{r.get('id','rate_limit')}")
        if key not in grouped:
            grouped[key] = {
                "target": target, "finding": finding, "severity": sev,
                "tools": set(), "count": 0,
                "confidence": r.get("confidence"),
                "decoy_suspected": r.get("decoy_suspected", False),
                "category": r.get("category"),
                "evidence": r.get("evidence") or [],
                "remediation": r.get("remediation") or "",
                "references": r.get("references") or [],
                "cwe": r.get("cwe"), "cve": r.get("cve"),
                "known_exploited": r.get("known_exploited", False),
                "epss_score": r.get("epss_score"),
                "positive_control": _pc,
            }
        e = grouped[key]
        e["count"] += 1
        e["tools"].add(r.get("tool", "unknown"))
        if SEVERITY_ORDER.get(sev, 99) < SEVERITY_ORDER.get(e["severity"], 99):
            e["severity"] = sev

    _ranked_all = sorted(grouped.values(),
                         key=lambda x: (SEVERITY_ORDER.get(x["severity"], 99), -x["count"], x["target"]))
    ranked = [r for r in _ranked_all if not r.get("positive_control")]

    try:
        sys.path.insert(0, TOOLS_ROOT + "/common")
        from assets import record_run as _record_run
        targets = sorted({r.get("target", "") for r in rows if r.get("target")})
        by_sev = {}
        for r in rows:
            k = (r.get("severity") or "info").lower()
            by_sev[k] = by_sev.get(k, 0) + 1
        for t in targets[:5]:
            _record_run(t, str(run_dir), len(ranked), by_sev)
    except Exception:
        pass

    json_summary = {
        "run_dir": str(run_dir),
        "raw_records": len(rows),
        "unique_findings": len(ranked),
        "by_tool": dict(tool_counts),
        "findings": [{**item, "tools": sorted(item["tools"])} for item in ranked],
    }
    (run_dir / "report.json").write_text(json.dumps(json_summary, indent=2), encoding="utf-8")

    _date = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    _scope_notes = ""
    try:
        sp = None
        if args.scope:
            cand = Path(args.scope)
            if not cand.exists() and "/" not in args.scope and not args.scope.endswith(".json"):
                alt = Path(TOOLS_ROOT + "/config/scopes") / f"{args.scope}.json"
                if alt.exists():
                    cand = alt
            if cand.exists():
                sp = cand
        if sp is None:
            sp = Path(TOOLS_ROOT + "/config/scope.json")
        if sp.exists():
            sd = json.loads(sp.read_text(encoding="utf-8"))
            _scope_notes = sd.get("notes", "") or ""
    except Exception:
        pass

    lines = [f"# Ninja Run Report: `{run_dir.name}`", "", f"- Date: **{_date}**"]
    if _scope_notes:
        lines.append(f"- Scope notes: {_scope_notes}")
    lines += [
        f"- Raw records: **{len(rows)}**",
        f"- Unique findings: **{len(ranked)}**",
        f"- Tool counts: `{dict(tool_counts)}`",
        "",
    ]
    _pos_entries = [r for r in _ranked_all if r.get("positive_control")]
    lines += _positive_control_lines(_pos_entries)
    lines += _priority_lines(ranked)
    lines += ["## Findings (Severity Ranked)", ""]
    if not ranked:
        lines.append("_No findings recorded._")
    else:
        for item in ranked:
            tools_str = ", ".join(sorted(item["tools"]))
            lines.append(
                f"- **[{item['severity'].upper()}]** `{item['target']}` — {item['finding']} "
                f"(x{item['count']}, via `{tools_str}`)"
            )
            lines.extend(_render_finding_detail(item))

    report_md = run_dir / "report.md"
    report_md.write_text("\n".join(lines) + "\n", encoding="utf-8")
    try:
        sys.path.insert(0, TOOLS_ROOT + "/common")
        from html_report import render as _render_html
        _html = _render_html(run_dir)
    except Exception:
        _html = None
    print(json.dumps({"status": "ok", "report_md": str(report_md),
                      "report_html": str(_html) if _html else None,
                      "unique": len(ranked)}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
