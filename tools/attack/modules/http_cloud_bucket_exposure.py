"""Cloud bucket exposure: derive bucket names from the target domain and check
public storage providers (S3, GCS, Azure Blob) for a listing.

Design note: bucket hostnames are public cloud storage endpoints (s3.amazonaws.com
etc.) — NOT the target. The module uses its own allowlist of known providers and
does not use session.in_scope() for those hostnames (scope gate is about targets,
not about public bucket existence checks).

Only reports confirmed exposure: HTTP 200 with a bucket-listing body (ListBucketResult,
Contents, <EnumerationResults>). 403/404 is not "confirmed".

Non-destructive: GET/HEAD only, no writes.
"""
import re
import sys
import urllib.request
import urllib.error
from pathlib import Path
from urllib.parse import urlparse
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from base import AttackModule, Result

PROVIDERS = [
    ("aws-s3", "{name}.s3.amazonaws.com"),
    ("gcp-gcs", "{name}.storage.googleapis.com"),
    ("azure-blob", "{name}.blob.core.windows.net"),
    ("do-spaces", "{name}.nyc3.digitaloceanspaces.com"),
]

# response markers for a public bucket listing
LISTING_MARKERS = (
    "<ListBucketResult",
    "<Contents>",
    "<EnumerationResults",
    "<EnumerationResults ",
    "<Blobs>",
)


def _derive_names(domain: str) -> list:
    base = domain.lower()
    if base.startswith("www."):
        base = base[4:]
    parts = base.split(".")
    names = {base, base.replace(".", "-")}
    if len(parts) > 2:
        names.add(parts[-2] + "." + parts[-1])  # just root
    return sorted(names)


def _probe(url: str, timeout: float = 8.0) -> tuple:
    """Return (status, body_prefix, content_type)."""
    req = urllib.request.Request(url, headers={"User-Agent": "NinjaBucket/1.0"}, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read(8192).decode("utf-8", "ignore")
            ct = r.headers.get("Content-Type", "")
            return r.status, body, ct
    except urllib.error.HTTPError as e:
        try:
            body = e.read(2048).decode("utf-8", "ignore")
        except Exception:
            body = ""
        return e.code, body, ""
    except Exception:
        return 0, "", ""


class HttpCloudBucketExposure(AttackModule):
    name = "http_cloud_bucket_exposure"
    cve = None
    severity = "high"
    applies_to = ()
    kind = "http"

    def check(self, target, session):
        domain = _host_domain(target)
        names = _derive_names(domain)
        confirmed = []
        checked = 0
        for name in names[:3]:
            for pname, pattern in PROVIDERS:
                url = "https://" + pattern.format(name=name)
                checked += 1
                st, body, ct = _probe(url)
                if st == 200:
                    low = body.lower()
                    if any(m.lower() in low for m in LISTING_MARKERS):
                        confirmed.append(f"{pname}: {url} -> 200 with listing")
        if confirmed:
            return Result(module=self.name, target=target, confirmed=True,
                          severity=self.severity,
                          evidence="; ".join(confirmed[:5]))
        return Result(module=self.name, target=target, confirmed=False,
                      severity=self.severity,
                      evidence=f"checked {checked} bucket URL(s) for domain {domain}, no public listing found")


def _host_domain(target: str) -> str:
    u = urlparse(target if "://" in target else f"http://{target}")
    h = (u.hostname or target).lower()
    return h
