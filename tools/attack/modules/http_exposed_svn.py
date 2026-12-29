"""Exposed .svn directory."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from base import AttackModule, Result

class HttpExposedSvn(AttackModule):
    name = "http_exposed_svn"; cve = None; severity = "high"; applies_to = (); kind = "http"
    def check(self, target, session):
        base = target.rstrip("/")
        for p in ("/.svn/entries", "/.svn/wc.db"):
            st, _h, body = session.get(base + p)
            if st != 200 or not body:
                continue
            # SPA catch-all returns the index HTML on any path; require real SVN content
            if p.endswith("wc.db"):
                if body.startswith("SQLite format 3") or "SQLite format 3" in body:
                    return Result(module=self.name, target=target, confirmed=True, severity=self.severity,
                                  evidence=f"{p} returned SQLite/SVN wc.db content")
            else:
                low = body.lower()
                if ("svn" in low or "dir" in low and "12" in body) and "<html" not in low[:200]:
                    return Result(module=self.name, target=target, confirmed=True, severity=self.severity,
                                  evidence=f"{p} returned svn entries content")
        return Result(module=self.name, target=target, confirmed=False, severity=self.severity,
                      evidence="no exposed .svn detected")
