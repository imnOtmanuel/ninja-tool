"""CORS: Access-Control-Allow-Origin: * with Allow-Credentials: true."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from base import AttackModule, Result

class HttpCorsMisconfig(AttackModule):
    name = "http_cors_misconfig"; cve = None; severity = "medium"; applies_to = (); kind = "http"
    def check(self, target, session):
        base = target.rstrip("/")
        st, h, _ = session.get(base + "/", headers={"Origin": "https://evil.example"})
        acao = (h.get("access-control-allow-origin") or "").strip()
        acac = (h.get("access-control-allow-credentials") or "").strip().lower()
        if acao == "*" and acac == "true":
            return Result(module=self.name, target=target, confirmed=True, severity=self.severity,
                          evidence="ACAO=* with ACAC=true")
        return Result(module=self.name, target=target, confirmed=False, severity=self.severity,
                      evidence=f"ACAO={acao or 'none'} ACAC={acac or 'none'}")
