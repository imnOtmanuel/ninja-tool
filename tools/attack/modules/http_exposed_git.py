"""Exposed .git directory (source code leak)."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from base import AttackModule, Result

class HttpExposedGit(AttackModule):
    name = "http_exposed_git"; cve = None; severity = "high"; applies_to = (); kind = "http"
    def check(self, target, session):
        base = target.rstrip("/")
        for p in ("/.git/HEAD", "/.git/config"):
            st, _h, body = session.get(base + p)
            if st != 200 or not body:
                continue
            if "<html" in body.lower()[:200]:
                continue  # SPA catch-all
            if "ref: refs/" in body or "[core]" in body:
                return Result(module=self.name, target=target, confirmed=True, severity=self.severity,
                              evidence=f"{p} returned git content")
        return Result(module=self.name, target=target, confirmed=False, severity=self.severity,
                      evidence="no exposed .git detected")
