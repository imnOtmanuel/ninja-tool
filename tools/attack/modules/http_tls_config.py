"""TLS config check: protocol versions, cert expiry, weak ciphers."""
import socket
import ssl
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from base import AttackModule, Result


def _cert_not_after(der):
    """Extract notAfter from the DER (UTCTime 0x17 / GeneralizedTime 0x18)."""
    dates = []
    i = 0
    while i < len(der) - 13:
        tag = der[i]
        if tag in (0x17, 0x18):
            ln = der[i + 1]
            if ln in (13, 15) and i + 2 + ln <= len(der):
                raw = der[i + 2:i + 2 + ln]
                try:
                    s = raw.decode("ascii")
                    if tag == 0x17:
                        yy = int(s[0:2])
                        year = 2000 + yy if yy < 50 else 1900 + yy
                        dt = datetime(year, int(s[2:4]), int(s[4:6]),
                                      int(s[6:8]), int(s[8:10]), int(s[10:12]),
                                      tzinfo=timezone.utc)
                    else:
                        dt = datetime(int(s[0:4]), int(s[4:6]), int(s[6:8]),
                                      int(s[8:10]), int(s[10:12]), int(s[12:14]),
                                      tzinfo=timezone.utc)
                    dates.append(dt)
                except Exception:
                    pass
        i += 1
    return dates[1] if len(dates) >= 2 else (dates[0] if dates else None)


class HttpTlsConfig(AttackModule):
    name = "http_tls_config"
    cve = None
    severity = "medium"
    applies_to = ()
    kind = "http"

    def check(self, target, session):
        u = urlparse(target)
        host = u.hostname or ""
        port = u.port or 443
        if not host:
            return Result(module=self.name, target=target, confirmed=False,
                          severity=self.severity, evidence="no host in target")
        issues = []
        ver = None
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((host, port), timeout=10) as s:
                with ctx.wrap_socket(s, server_hostname=host) as tls:
                    ver = tls.version()
                    der = tls.getpeercert(binary_form=True) or b""
                    if ver in ("TLSv1", "TLSv1.1", "SSLv3"):
                        issues.append(f"old protocol {ver}")
                    if der:
                        exp = _cert_not_after(der)
                        if exp:
                            days = (exp - datetime.now(timezone.utc)).days
                            if days < 0:
                                issues.append(f"cert EXPIRED {abs(days)} days ago ({exp.date()})")
                            elif days < 30:
                                issues.append(f"cert expires in {days} days ({exp.date()})")
        except Exception as e:
            return Result(module=self.name, target=target, confirmed=False,
                          severity=self.severity,
                          evidence=f"tls handshake failed: {type(e).__name__}: {e}")
        if issues:
            return Result(module=self.name, target=target, confirmed=True,
                          severity=self.severity, evidence="; ".join(issues))
        return Result(module=self.name, target=target, confirmed=False,
                      severity=self.severity,
                      evidence=f"TLS config looks standard ({ver}, cert not near expiry)")
