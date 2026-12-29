"""Bounded common-path check (10 paths, no wordlist attack)."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from base import AttackModule, Result

PATHS = ["/admin", "/backup", "/api", "/debug", "/config", "/.git", "/.env",
         "/server-status", "/phpinfo.php", "/.svn"]

class HttpDirectoryBruteforce(AttackModule):
    name = "http_directory_bruteforce"; cve = None; severity = "medium"; applies_to = (); kind = "http"
    def check(self, target, session):
        base = target.rstrip("/")
        # Baseline: fetch root to detect SPA catch-all (any unknown path returns the same HTML)
        root_st, _rh, root_body = session.get(base + "/")
        root_norm = (root_body or "").strip()[:4000]
        hits = []
        for p in PATHS[:10]:
            st, _h, b = session.get(base + p)
            if st != 200 or not b:
                continue
            b_norm = b.strip()[:4000]
            # if the body matches root, it's the SPA catch-all, not a real hit
            if root_norm and b_norm == root_norm:
                continue
            # additional sanity: body should look like something meaningful for that path
            if p == "/.git" and "ref: refs/" not in b and "[core]" not in b:
                continue
            if p == "/.env" and "=" not in b:
                continue
            if p == "/.svn" and "svn" not in b.lower():
                continue
            if p == "/phpinfo.php" and "phpinfo" not in b.lower() and "php version" not in b.lower():
                continue
            hits.append(p)
        if hits:
            return Result(module=self.name, target=target, confirmed=True, severity=self.severity,
                          evidence=f"accessible common paths (distinct content): {', '.join(hits)}")
        return Result(module=self.name, target=target, confirmed=False, severity=self.severity,
                      evidence="none of the 10 common paths returned distinct non-root content")
