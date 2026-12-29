"""Trap/redirect suspicion scoring. Pure functions, no network."""
from dataclasses import dataclass, field
from typing import List, Optional

@dataclass
class Hop:
    url_host: str
    resolved_ip: str
    asn: Optional[str] = None
    ttl: Optional[int] = None
    cert_cn: Optional[str] = None
    cert_san: List[str] = field(default_factory=list)
    banner: Optional[str] = None
    status: Optional[int] = None
    location: Optional[str] = None

@dataclass
class Trace:
    hops: List[Hop] = field(default_factory=list)

@dataclass
class SuspicionReport:
    score: int = 0
    reasons: List[str] = field(default_factory=list)
    verdict: str = "clean"

    def add(self, points, reason):
        self.score += points
        self.reasons.append(reason)

def _cert_matches(cert_cn, cert_san, host):
    if cert_cn and cert_cn.lower() == host.lower():
        return True
    for san in (cert_san or []):
        if san.lower() == host.lower():
            return True
        if san.startswith("*.") and host.lower().endswith(san[1:].lower()):
            return True
    return False

def score_trace(trace: Trace) -> SuspicionReport:
    r = SuspicionReport()
    hops = trace.hops
    if not hops:
        return r
    for i, h in enumerate(hops):
        if h.cert_cn or h.cert_san:
            if not _cert_matches(h.cert_cn, h.cert_san, h.url_host):
                r.add(25, f"hop{i}: cert CN/SAN does not match host {h.url_host}")
        if h.ttl is not None and h.ttl < 40:
            r.add(15, f"hop{i}: low TTL ({h.ttl}) suggests trap/sinkhole")
    for i in range(1, len(hops)):
        prev, cur = hops[i - 1], hops[i]
        if prev.asn and cur.asn and prev.asn != cur.asn:
            r.add(20, f"hop{i}: ASN changed {prev.asn}->{cur.asn}")
        if prev.status in (301, 302, 307, 308):
            r.add(5, f"hop{i}: follows HTTP redirect")
    domains = {h.url_host.lower() for h in hops}
    if len(domains) > 1:
        r.add(10, f"host changed across chain: {sorted(domains)}")
    if r.score >= 60:
        r.verdict = "likely-trap"
    elif r.score >= 30:
        r.verdict = "suspicious"
    else:
        r.verdict = "clean"
    return r
