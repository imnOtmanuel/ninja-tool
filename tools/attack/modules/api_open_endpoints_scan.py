"""Probe a list of API paths from a file; 200 with JSON (no token) = critical.

Reads paths from NINJA_ROUTES_FILE env (default /tmp/ninja_routes.json) —
a JSON array of path strings like ["/api/admin/businesses", ...].
If no file, returns not-confirmed with instructions.
"""
import json
import os
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from base import AttackModule, Result


class ApiOpenEndpointsScan(AttackModule):
    name = "api_open_endpoints_scan"
    cve = None
    severity = "critical"
    applies_to = ()
    kind = "http"

    def check(self, target, session):
        routes_file = os.environ.get("NINJA_ROUTES_FILE", "/tmp/ninja_routes.json")
        p = Path(routes_file)
        if not p.exists():
            return Result(module=self.name, target=target, confirmed=False,
                          severity=self.severity,
                          evidence=f"no route list at {routes_file} (set NINJA_ROUTES_FILE or create /tmp/ninja_routes.json)")
        routes = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(routes, list):
            return Result(module=self.name, target=target, confirmed=False,
                          severity=self.severity, evidence="routes file is not a JSON array")
        base = target.rstrip("/")
        open_hits = []
        tested = 0
        for r in routes[:120]:
            if not isinstance(r, str) or not r.startswith("/"):
                continue
            tested += 1
            st, h, b = session.get(base + r)
            if st == 200 and b and ("application/json" in (h.get("content-type", "") or "")
                                    or b.lstrip().startswith("{")
                                    or b.lstrip().startswith("[")):
                open_hits.append((r, len(b)))
        if open_hits:
            return Result(module=self.name, target=target, confirmed=True,
                          severity=self.severity,
                          evidence=f"{len(open_hits)} route(s) returned 200 JSON without token: {open_hits[:12]}")
        return Result(module=self.name, target=target, confirmed=False,
                      severity=self.severity,
                      evidence=f"tested {tested} route(s), none returned 200 JSON without auth")
