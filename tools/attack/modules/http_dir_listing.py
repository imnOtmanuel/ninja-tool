"""Directory listing enabled on common paths (Apache/nginx misconfig)."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from base import AttackModule, Result

PATHS = ["/", "/icons/", "/uploads/", "/images/"]
MARKERS = ("index of /", "<title>directory listing", "parent directory</a>")


class HttpDirListing(AttackModule):
    name = "http_dir_listing"
    cve = None
    severity = "medium"
    applies_to = ()
    kind = "http"

    def check(self, target: str, session) -> Result:
        base = target.rstrip("/")
        for p in PATHS:
            st, hdrs, body = session.get(base + p)
            if st == 200 and body:
                low = body.lower()
                for m in MARKERS:
                    if m in low:
                        return Result(module=self.name, target=target, confirmed=True,
                                      severity=self.severity,
                                      evidence=f"directory listing at {p} ({m})")
        return Result(module=self.name, target=target, confirmed=False,
                      severity=self.severity,
                      evidence="no directory listing markers on common paths")
