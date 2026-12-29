"""security.txt present at /.well-known/security.txt (hygiene, informational)."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from base import AttackModule, Result

class HttpSecurityTxt(AttackModule):
    name = "http_security_txt_missing"; cve = None; severity = "info"; applies_to = (); kind = "http"
    def check(self, target, session):
        base = target.rstrip("/")
        st, _h, body = session.get(base + "/.well-known/security.txt")
        if st == 0:
            return Result(module=self.name, target=target, confirmed=False,
                          severity=self.severity,
                          evidence="target unreachable (status 0) — cannot assess security.txt")
        if st == 200 and body and "Contact:" in body:
            return Result(module=self.name, target=target, confirmed=False, severity=self.severity,
                          evidence="security.txt present")
        return Result(module=self.name, target=target, confirmed=True, severity=self.severity,
                      evidence="no security.txt at /.well-known/security.txt")
