"""Parse robots.txt Disallow lines + sitemap URLs, probe each path unauthenticated."""
import re
import sys
from pathlib import Path
from urllib.parse import urljoin, urlparse
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from base import AttackModule, Result

LOC_RE = re.compile(r"<loc>\s*(.*?)\s*</loc>", re.IGNORECASE)


class HttpRobotsSitemapAudit(AttackModule):
    name = "http_robots_sitemap_audit"
    cve = None
    severity = "medium"
    applies_to = ()
    kind = "http"

    def check(self, target, session):
        base = target.rstrip("/")
        host = urlparse(base).netloc.lower()
        paths = set()
        st, _h, body = session.get(base + "/robots.txt")
        if st == 200 and body:
            for line in body.splitlines():
                low = line.strip().lower()
                if low.startswith(("disallow:", "allow:")):
                    val = line.split(":", 1)[1].strip()
                    if val and val != "/" and val.startswith("/"):
                        paths.add(val.rstrip("/"))
                elif low.startswith("sitemap:"):
                    sm = line.split(":", 1)[1].strip()
                    if sm:
                        paths.add(sm)
        st2, _h2, smbody = session.get(base + "/sitemap.xml")
        if st2 == 200 and smbody:
            for loc in LOC_RE.findall(smbody):
                if urlparse(loc).netloc.lower() == host:
                    paths.add(loc)
        if not paths:
            return Result(module=self.name, target=target, confirmed=False,
                          severity=self.severity,
                          evidence="no robots.txt disallow paths or sitemap URLs found")
        exposed = []
        protected = 0
        probed = 0
        for p in sorted(paths)[:40]:
            url = p if p.startswith("http") else base + p
            if urlparse(url).netloc.lower() != host:
                continue
            probed += 1
            st3, h3, b3 = session.get(url)
            if st3 == 200 and b3:
                if "application/json" in (h3.get("content-type", "") or "") or b3.lstrip().startswith(("{", "[")):
                    exposed.append((p, "200 json", len(b3)))
                else:
                    exposed.append((p, "200", len(b3)))
            elif st3 in (401, 403):
                protected += 1
        if exposed:
            return Result(module=self.name, target=target, confirmed=True,
                          severity=self.severity,
                          evidence=f"probed {probed}, {len(exposed)} returned 200 unauthenticated: " +
                                   "; ".join(f"{p}({k},{n}b)" for p, k, n in exposed[:12]))
        return Result(module=self.name, target=target, confirmed=False,
                      severity=self.severity,
                      evidence=f"probed {probed} paths from robots/sitemap, {protected} returned 401/403, none 200")
