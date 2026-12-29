"""Deterministic correlator: groups + priority order (KEV -> EPSS -> severity -> confidence)."""
from collections import defaultdict


def _score(it):
    sev = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}.get(
        (it.get("severity") or "info").lower(), 0)
    conf = (it.get("confidence") or it.get("validation_status") or "informational").lower()
    conf_rank = {"confirmed": 2, "likely": 1, "informational": 0, "unconfirmed": 0}.get(conf, 0)
    kev = 2 if it.get("known_exploited") else 0
    try:
        epss = float(it.get("epss_score") or 0.0)
    except (TypeError, ValueError):
        epss = 0.0
    return (kev, round(epss, 3), sev, conf_rank)


def correlate(findings):
    """findings: list of Finding or dict records. Returns {'by_target': {...}, 'priority': [...]}."""
    items = []
    for f in findings:
        if isinstance(f, dict):
            items.append(f)
        else:
            items.append({
                "id": getattr(f, "id", ""),
                "target": getattr(f, "target", ""),
                "severity": getattr(f, "severity", "info"),
                "category": getattr(f, "category", ""),
                "confidence": getattr(f, "confidence", "informational"),
                "cve": getattr(f, "cve", None),
                "cwe": getattr(f, "cwe", None),
                "known_exploited": getattr(f, "known_exploited", False),
                "epss_score": getattr(f, "epss_score", None),
                "title": getattr(f, "title", ""),
                "evidence": getattr(f, "evidence", []),
            })
    by_target = defaultdict(list)
    for it in items:
        by_target[it.get("target", "")].append(it)
    priority = []
    for t, group in by_target.items():
        for it in sorted(group, key=_score, reverse=True):
            priority.append(it)
    return {"by_target": dict(by_target), "priority": priority}
