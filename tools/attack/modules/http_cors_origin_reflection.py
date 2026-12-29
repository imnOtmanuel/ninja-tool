"""CORS: does the server reflect an arbitrary Origin with credentials? """
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from base import AttackModule, Result

EVIL = "https://evil.example"

class HttpCorsOriginReflection(AttackModule):
    name = "http_cors_origin_reflection"
    cve = None
    severity = "high"
    applies_to = ()
    kind = "http"

    def check(self, target, session):
        base = target.rstrip("/")
        st, h, _ = session.get(base + "/", headers={"Origin": EVIL})
        acao = (h.get("access-control-allow-origin") or "").strip()
        acac = (h.get("access-control-allow-credentials") or "").strip().lower()
        if acao == EVIL and acac == "true":
            return Result(module=self.name, target=target, confirmed=True,
                          severity=self.severity,
                          evidence=f"origin {EVIL} reflected with ACAO=evil + ACAC=true")
        return Result(module=self.name, target=target, confirmed=False,
                      severity=self.severity,
                      evidence=f"ACAO={acao or 'none'} ACAC={acac or 'none'} for evil origin")
