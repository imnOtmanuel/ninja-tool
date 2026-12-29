"""Wide sensitive-path exposure check, content-verified (SPA catch-all safe)."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from base import AttackModule, Result

PATHS = [
    "/.git/HEAD", "/.git/config", "/.env", "/.svn/entries", "/.svn/wc.db",
    "/swagger", "/swagger.json", "/swagger-ui.html", "/openapi.json", "/api-docs",
    "/actuator", "/actuator/env", "/actuator/health", "/actuator/heapdump", "/actuator/metrics",
    "/metrics", "/debug", "/trace", "/heapdump", "/server-status", "/server-info",
    "/backup", "/backup.zip", "/backup.tar.gz", "/dump.sql", "/db.sql", "/db.sqlite",
    "/wp-login.php", "/wp-config.php", "/config.php", "/config.json", "/config.js",
    "/.well-known/security.txt", "/robots.txt", "/sitemap.xml",
    "/phpinfo.php", "/info.php", "/test.php", "/admin", "/admin/login", "/manager/html",
]


class HttpExposedPathsWide(AttackModule):
    name = "http_exposed_paths_wide"
    cve = None
    severity = "high"
    applies_to = ()
    kind = "http"

    def check(self, target, session):
        base = target.rstrip("/")
        root_st, _rh, root_body = session.get(base + "/")
        root_norm = (root_body or "").strip()[:4000]
        hits = []
        for p in PATHS:
            st, h, b = session.get(base + p)
            if st != 200 or not b:
                continue
            b_norm = b.strip()[:4000]
            if root_norm and b_norm == root_norm:
                continue  # SPA catch-all
            low = b.lower()
            if p.endswith(".git/HEAD") and "ref: refs/" not in b: continue
            if p.endswith(".git/config") and "[core]" not in b: continue
            if p.endswith(".env") and "=" not in b: continue
            if p.endswith(".svn/entries") and "<html" in low[:200]: continue
            if p.endswith(".svn/wc.db") and "sqlite format 3" not in low: continue
            if "swagger" in p and "swagger" not in low and "openapi" not in low: continue
            if "openapi" in p and "openapi" not in low and "swagger" not in low: continue
            if "actuator" in p and "status" not in low and "health" not in low and "propertysource" not in low and "_links" not in low: continue
            if p.endswith("phpinfo.php") and "phpinfo" not in low and "php version" not in low: continue
            if p.endswith("security.txt") and "contact:" not in low: continue
            if p.endswith("robots.txt") and "user-agent" not in low: continue
            if p.endswith("sitemap.xml") and "<urlset" not in low: continue
            if "wp-login" in p and "login" not in low: continue
            hits.append((p, st, len(b)))
        if hits:
            return Result(module=self.name, target=target, confirmed=True,
                          severity=self.severity,
                          evidence="; ".join(f"{p} ({sz}b)" for p, _, sz in hits[:20]))
        return Result(module=self.name, target=target, confirmed=False,
                      severity=self.severity,
                      evidence=f"none of {len(PATHS)} sensitive paths returned real content")
