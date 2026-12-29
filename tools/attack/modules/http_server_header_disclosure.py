"""Server header leaks product version (feeds the CVE lookup stage)."""
import re
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from base import AttackModule, Result

VER_RE = re.compile(r"([A-Za-z][\w.-]*)/(\d+[\w.]*)")


class HttpServerHeaderDisclosure(AttackModule):
    name = "http_server_header_disclosure"
    cve = None
    severity = "low"
    applies_to = ()
    kind = "http"

    def check(self, target: str, session) -> Result:
        base = target.rstrip("/")
        st, hdrs, _ = session.get(base + "/")
        if st == 0:
            return Result(module=self.name, target=target, confirmed=False,
                          severity=self.severity,
                          evidence="target unreachable (status 0)")
        server = hdrs.get("server", "")
        if not server:
            return Result(module=self.name, target=target, confirmed=False,
                          severity=self.severity,
                          evidence="no Server header")
        m = VER_RE.search(server)
        if m:
            return Result(module=self.name, target=target, confirmed=True,
                          severity=self.severity,
                          evidence=f"Server header discloses {m.group(1)}/{m.group(2)}: {server}")
        return Result(module=self.name, target=target, confirmed=False,
                      severity=self.severity,
                      evidence=f"Server header present but no version: {server}")
