"""Tarpit / deception consistency detection (heuristic).

Sends the same GET several times and checks whether the responses are
consistent: same status, same Server/X-Powered-By/Location, same body hash,
comparable latency. Inconsistency across identical requests is a signal of a
tarpit/deception layer, a WAF serving different content, or load balancing —
flagged as a heuristic, not a verdict. GET only, bounded repeats.
"""
import hashlib
import sys
import time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from base import AttackModule, Result

REPEATS = 3
LATENCY_ANOMALY_RATIO = 5.0


def _sig(status, headers, body):
    return (
        status,
        (headers.get("server") or "").lower(),
        (headers.get("x-powered-by") or "").lower(),
        (headers.get("location") or ""),
        hashlib.sha1((body or "").encode("utf-8", "ignore")).hexdigest()[:16],
    )


class HttpTarpitDetect(AttackModule):
    name = "http_tarpit_detect"
    cve = None
    severity = "medium"
    applies_to = ()
    kind = "http"

    def check(self, target, session):
        base = target.rstrip("/")
        url = base + "/"
        sigs = []
        latencies = []
        for _ in range(REPEATS):
            t0 = time.monotonic()
            st, h, b = session.get(url)
            latencies.append(time.monotonic() - t0)
            sigs.append(_sig(st, h, b))
        if sigs[0][0] == 0 and all(s[0] == 0 for s in sigs):
            return Result(module=self.name, target=target, confirmed=False,
                          severity=self.severity,
                          evidence="target unreachable on repeated GETs")
        uniq = set(sigs)
        if len(uniq) > 1:
            statuses = sorted({s[0] for s in sigs})
            servers = sorted({s[1] for s in sigs if s[1]})
            hashes = len({s[4] for s in sigs})
            ev = (f"inconsistent responses across {REPEATS} identical GETs: "
                  f"statuses={statuses}, servers={servers or ['-']}, distinct body hashes={hashes}")
            return Result(module=self.name, target=target, confirmed=True,
                          severity=self.severity, evidence=ev)
        lo, hi = min(latencies), max(latencies)
        if lo > 0 and hi / lo > LATENCY_ANOMALY_RATIO and hi - lo > 0.5:
            return Result(module=self.name, target=target, confirmed=True,
                          severity=self.severity,
                          evidence=f"latency anomaly across identical GETs: min={lo:.2f}s max={hi:.2f}s "
                                   f"(ratio {hi/lo:.1f}x) — possible tarpit / slow-path")
        return Result(module=self.name, target=target, confirmed=False,
                      severity=self.severity,
                      evidence=f"{REPEATS} identical GETs consistent (status {sigs[0][0]}, "
                               f"same body hash, latency {lo:.2f}-{hi:.2f}s)")
