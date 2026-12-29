"""Spring Boot Actuator exposure (misconfig, no CVE claimed).

Checks /actuator/env and /actuator/heapdump; confirms when /actuator/env
returns 200 with a JSON body containing propertySources (the typical
exposure signature).
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from base import AttackModule, Result

PATHS = ["/actuator/env", "/actuator/heapdump", "/actuator/health"]


class CveSpringActuator(AttackModule):
    name = "cve_verify_spring_actuator"
    cve = None
    severity = "high"
    applies_to = ("spring", "java", "tomcat")
    kind = "http"

    def check(self, target: str, session) -> Result:
        base = target.rstrip("/")
        for p in PATHS:
            st, hdrs, body = session.get(base + p)
            if st == 200 and body:
                if "propertysources" in body.lower() or "activeprofiles" in body.lower():
                    return Result(module=self.name, target=target, confirmed=True,
                                  severity=self.severity,
                                  evidence=f"exposed actuator at {p} (propertySources present)")
                if p.endswith("heapdump") and len(body) > 1024:
                    return Result(module=self.name, target=target, confirmed=True,
                                  severity=self.severity,
                                  evidence=f"heapdump exposed at {p} ({len(body)} bytes)")
        return Result(module=self.name, target=target, confirmed=False,
                      severity=self.severity,
                      evidence="no actuator exposure detected on common paths")
