"""Classify a Hop: is it a CDN edge, an anycast IP, or a plain origin?

These are *signals*. They never claim to unmask an origin. Real origin
discovery needs CT logs / DNS history / subdomain enum — not this module.
"""
from dataclasses import dataclass, field
from typing import List, Optional
from .heuristics import Hop

CDN_ASNS = {
    "AS13335": "Cloudflare",
    "AS209242": "Cloudflare",
    "AS54113": "Fastly",
    "AS16625": "Akamai",
    "AS20940": "Akamai",
    "AS19551": "Imperva",
    "AS20473": "Vultr/CDN-ish",
    "AS14061": "DigitalOcean (origin VPS, not CDN)",
}

CDN_HEADERS = {
    "cloudflare": "Cloudflare",
    "akamai": "Akamai",
    "fastly": "Fastly",
    "imperva": "Imperva",
    "sucuri": "Sucuri",
    "amazons3": "AWS S3",
    "cloudfront": "AWS CloudFront",
}

@dataclass
class Classification:
    cdn: Optional[str] = None
    reasons: List[str] = field(default_factory=list)
    ip_changed: bool = False

def classify_hop(hop: Hop) -> Classification:
    c = Classification()
    if hop.asn and hop.asn in CDN_ASNS:
        c.cdn = CDN_ASNS[hop.asn]
        c.reasons.append(f"ASN {hop.asn} is {c.cdn}")
    banner = (hop.banner or "").lower()
    for needle, name in CDN_HEADERS.items():
        if needle in banner:
            c.cdn = c.cdn or name
            c.reasons.append(f"banner mentions {name}")
    if hop.cert_san:
        wildcard = any(s.startswith("*.") for s in hop.cert_san)
        if wildcard and c.cdn:
            c.reasons.append(f"wildcard SAN consistent with {c.cdn} edge")
    return c

def detect_ip_change(previous: Hop, current: Hop) -> bool:
    """True if same url_host resolved to a different IP between probes."""
    return (previous.url_host.lower() == current.url_host.lower()
            and previous.resolved_ip != current.resolved_ip)
