"""Subdomain takeover check: dangling CNAME to unclaimed service.

Reads subdomains from NINJA_SUBDOMAINS_FILE (default /tmp/ninja_subdomains.json,
a JSON array of hostnames from recon). For each host, resolves CNAME and
checks for known unclaimed-service fingerprints.
"""
import json
import os
import socket
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from base import AttackModule, Result

# fingerprints that indicate an unclaimed third-party service
UNCLAIMED_HINTS = (
    "no such app", "there isn't a github pages site here", "repository not found",
    "no such bucket", "the specified bucket does not exist", "nosuchbucket",
    "heroku | no such app", "project not found", "not found on",
    "this page is not yet configured", "deployment not found",
)

class HttpSubdomainTakeoverCheck(AttackModule):
    name = "http_subdomain_takeover_check"
    cve = None
    severity = "high"
    applies_to = ()
    kind = "http"

    def check(self, target, session):
        sfile = os.environ.get("NINJA_SUBDOMAINS_FILE", "/tmp/ninja_subdomains.json")
        p = Path(sfile)
        if not p.exists():
            return Result(module=self.name, target=target, confirmed=False,
                          severity=self.severity,
                          evidence=f"no subdomain list at {sfile} (set NINJA_SUBDOMAINS_FILE or create the file)")
        subs = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(subs, list) or not subs:
            return Result(module=self.name, target=target, confirmed=False,
                          severity=self.severity, evidence="subdomain list empty")
        hits = []
        checked = 0
        for sub in subs[:50]:
            if not isinstance(sub, str):
                continue
            checked += 1
            try:
                cname = socket.gethostbyname_ex(sub)[0]  # resolve exists
            except Exception:
                continue
            for scheme in ("https", "http"):
                url = f"{scheme}://{sub}/"
                st, _h, body = session.get(url)
                if st == 200 and body:
                    low = body.lower()
                    for hint in UNCLAIMED_HINTS:
                        if hint in low:
                            hits.append((sub, hint, st))
                            break
                    break
        if hits:
            return Result(module=self.name, target=target, confirmed=True,
                          severity=self.severity,
                          evidence=f"checked {checked} subdomains, possible takeover: {hits[:8]}")
        return Result(module=self.name, target=target, confirmed=False,
                      severity=self.severity,
                      evidence=f"checked {checked} subdomains, no unclaimed-service fingerprint")
