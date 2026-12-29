"""Batch IDOR: run api_idor_auto_enum over all numeric-ID routes from a list file.

Reads routes from NINJA_NUMERIC_ROUTES_FILE (default /tmp/ninja_numeric_routes.json,
a JSON array of URLs with numeric IDs, e.g. ["http://host/api/items/42", ...]).
"""
import json
import os
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from base import AttackModule, Result

class ApiIdorBatch(AttackModule):
    name = "api_idor_batch"
    cve = None
    severity = "high"
    applies_to = ()
    kind = "http"

    def check(self, target, session):
        rfile = os.environ.get("NINJA_NUMERIC_ROUTES_FILE", "/tmp/ninja_numeric_routes.json")
        p = Path(rfile)
        if not p.exists():
            return Result(module=self.name, target=target, confirmed=False,
                          severity=self.severity,
                          evidence=f"no numeric routes list at {rfile}")
        routes = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(routes, list) or not routes:
            return Result(module=self.name, target=target, confirmed=False,
                          severity=self.severity, evidence="numeric routes list empty")
        # delegate to the single-URL module per route
        try:
            sys.path.insert(0, str(Path(__file__).resolve().parent))
            from modules.api_idor_auto_enum import ApiIdorAutoEnum
            single = ApiIdorAutoEnum()
        except Exception as e:
            return Result(module=self.name, target=target, confirmed=False,
                          severity=self.severity, evidence=f"could not load api_idor_auto_enum: {e}")
        hits = []
        tested = 0
        for u in routes[:30]:
            if not isinstance(u, str):
                continue
            tested += 1
            try:
                r = single.check(u, session)
            except Exception:
                continue
            if r.confirmed:
                hits.append((u, r.evidence[:120]))
        if hits:
            return Result(module=self.name, target=target, confirmed=True,
                          severity=self.severity,
                          evidence=f"tested {tested} numeric-ID URLs, {len(hits)} IDOR hit(s): {hits[:6]}")
        return Result(module=self.name, target=target, confirmed=False,
                      severity=self.severity,
                      evidence=f"tested {tested} numeric-ID URLs, no IDOR hit")
