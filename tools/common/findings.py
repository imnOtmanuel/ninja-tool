"""Structured finding model with CWE, KEV, EPSS, validation_status."""
from dataclasses import dataclass, field
from typing import Optional

CWE_MAP = {
    'http_rate_limit_characterize': 'CWE-799',
    'http_tarpit_detect': 'CWE-693',
    'http_cloud_bucket_exposure': 'CWE-284',

    'http_dns_hygiene': 'CWE-16',

    'api_js_bundle_taint': 'CWE-79',

    'http_cors_misconfig': 'CWE-942', 'http_cors_origin_reflection': 'CWE-942',
    'http_open_redirect': 'CWE-601',
    'http_exposed_git': 'CWE-538', 'http_exposed_env': 'CWE-538',
    'http_exposed_svn': 'CWE-538', 'http_exposed_paths_wide': 'CWE-538',
    'http_trace_enabled': 'CWE-749', 'http_put_enabled': 'CWE-749',
    'http_methods_enabled': 'CWE-749',
    'http_dir_listing': 'CWE-548', 'http_directory_bruteforce': 'CWE-548',
    'http_security_txt_missing': 'CWE-1006',
    'http_security_headers_deep': 'CWE-693',
    'http_hsts_preload_check': 'CWE-319',
    'http_cookie_scope_check': 'CWE-1004',
    'http_session_cookie_flags': 'CWE-614',
    'http_server_header_disclosure': 'CWE-200',
    'http_login_enumeration': 'CWE-204',
    'http_login_rate_limit': 'CWE-307',
    'jwt_alg_none': 'CWE-347', 'http_jwt_config_check': 'CWE-347',
    'auth_basic_bypass': 'CWE-287', 'auth_default_creds': 'CWE-798',
    'http_path_normalization_bypass': 'CWE-22',
    'http_csrf_check': 'CWE-352',
    'http_ssrf_candidate_check': 'CWE-918',
    'http_graphql_introspection': 'CWE-200',
    'api_idor_response_diff': 'CWE-639', 'api_idor_auto_enum': 'CWE-639',
    'api_idor_batch': 'CWE-639',
    'api_open_endpoints_scan': 'CWE-287',
    'api_js_bundle_discovery': 'CWE-200',
    'api_js_bundle_route_enum': 'CWE-200',
    'http_robots_sitemap_audit': 'CWE-200',
    'http_subdomain_takeover_check': 'CWE-284',
    'cve_verify_apache_traversal': 'CWE-22',
    'cve_verify_nginx_range': 'CWE-191',
    'cve_verify_nginx_merge_slash': 'CWE-22',
    'cve_verify_spring_actuator': 'CWE-200',
    'http_tls_config': 'CWE-295',
}


@dataclass
class Finding:
    id: str
    target: str
    severity: str = "info"
    category: str = ""
    confidence: str = "informational"
    title: str = ""
    evidence: list = field(default_factory=list)
    remediation: str = ""
    references: list = field(default_factory=list)
    cve: Optional[str] = None
    cwe: Optional[str] = None
    known_exploited: bool = False
    epss_score: Optional[float] = None
    validation_status: str = "unconfirmed"
    decoy_suspected: bool = False

    def to_record(self, tool: str, timestamp: str) -> dict:
        title = self.title or self.id
        legacy = f"{'CONFIRMED' if self.confidence == 'confirmed' else 'not confirmed'}: {self.cve or title} — " + \
                 ("; ".join(self.evidence) if self.evidence else "")
        rec = {
            "timestamp": timestamp, "tool": tool, "target": self.target,
            "severity": self.severity if self.confidence == "confirmed" else "info",
            "finding": legacy, "id": self.id, "category": self.category,
            "confidence": self.confidence, "title": title,
            "evidence": list(self.evidence), "remediation": self.remediation,
            "references": list(self.references),
            "cwe": self.cwe, "known_exploited": self.known_exploited,
            "epss_score": self.epss_score,
            "validation_status": self.validation_status,
            "decoy_suspected": bool(self.decoy_suspected),
        }
        if self.cve:
            rec["cve"] = self.cve
        return rec


def from_record(rec: dict) -> Finding:
    conf = rec.get("confidence")
    if not conf:
        f = rec.get("finding") or ""
        conf = "confirmed" if f.startswith("CONFIRMED") else "informational"
    return Finding(
        id=rec.get("id") or rec.get("tool") or "unknown",
        target=rec.get("target", ""),
        severity=rec.get("severity", "info"),
        category=rec.get("category", ""),
        confidence=conf,
        title=rec.get("title") or rec.get("finding", ""),
        evidence=rec.get("evidence") or [],
        remediation=rec.get("remediation", ""),
        references=rec.get("references") or [],
        cve=rec.get("cve"), cwe=rec.get("cwe"),
        known_exploited=bool(rec.get("known_exploited", False)),
        epss_score=rec.get("epss_score"),
        validation_status=rec.get("validation_status", "unconfirmed"),
        decoy_suspected=bool(rec.get("decoy_suspected", False)),
    )
