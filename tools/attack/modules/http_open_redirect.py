"""Open redirect via common parameters pointing to an external URL."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from base import AttackModule, Result

PARAMS = ["next", "redirect", "url", "return", "goto"]
EVIL = "https://evil.example/"

class HttpOpenRedirect(AttackModule):
    name = "http_open_redirect"; cve = None; severity = "medium"; applies_to = (); kind = "http"
    def check(self, target, session):
        base = target.rstrip("/")
        for p in PARAMS:
            url = f"{base}/?{p}={EVIL}"
            st, h, _ = session.get_no_redirect(url)
            if st in (301, 302, 303, 307, 308):
                loc = (h.get("location") or "")
                if "evil.example" in loc:
                    return Result(module=self.name, target=target, confirmed=True, severity=self.severity,
                                  evidence=f"open redirect via ?{p}= -> Location: {loc}")
        return Result(module=self.name, target=target, confirmed=False, severity=self.severity,
                      evidence="no open redirect on common params")
