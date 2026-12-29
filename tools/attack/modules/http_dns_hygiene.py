"""DNS email hygiene: SPF, DMARC, DKIM.

Lookup: DoH (DNS-over-HTTPS JSON, Cloudflare) first — HTTPS works in proot
even when UDP/53 to the resolver is blocked. Falls back to `dig` if DoH fails.
A query failure returns None -> the module reports "cannot assess", never
"missing record" (no false positives when DNS is unreachable).
"""
import json
import subprocess
import sys
import urllib.request
import urllib.error
import urllib.parse
from pathlib import Path
from urllib.parse import urlparse
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from base import AttackModule, Result

DOH_URL = "https://cloudflare-dns.com/dns-query"
DKIM_SELECTORS = ("default", "google", "k1", "mail", "selector1", "selector2")


def _strip(v: str) -> str:
    return (v or "").strip().strip('"').replace('" "', "")


def _doh_txt(name: str):
    url = DOH_URL + "?" + urllib.parse.urlencode({"name": name, "type": "TXT"})
    req = urllib.request.Request(url, headers={
        "Accept": "application/dns-json", "User-Agent": "NinjaDns/1.0"})
    with urllib.request.urlopen(req, timeout=8) as r:
        data = json.loads(r.read().decode("utf-8", "ignore"))
    out = []
    for ans in data.get("Answer", []) or []:
        try:
            if int(ans.get("type", 0)) == 16:
                out.append(_strip(ans.get("data", "")))
        except (TypeError, ValueError):
            continue
    return out


def _dig_txt(name: str):
    try:
        out = subprocess.check_output(
            ["dig", "+short", "+time=3", "+tries=1", "TXT", name],
            timeout=8, text=True, stderr=subprocess.PIPE)
    except FileNotFoundError:
        return None
    except subprocess.CalledProcessError as e:
        err = (e.stderr or "").lower()
        if "timed out" in err or "no servers could be reached" in err:
            return None
        return []
    except Exception:
        return None
    vals = []
    for line in out.splitlines():
        v = _strip(line)
        if v:
            vals.append(v)
    return vals


def _dns_txt(name: str):
    """DoH first, dig fallback. None = DNS cannot be queried at all."""
    try:
        return _doh_txt(name)
    except Exception:
        pass
    return _dig_txt(name)


class HttpDnsHygiene(AttackModule):
    name = "http_dns_hygiene"
    cve = None
    severity = "medium"
    applies_to = ()
    kind = "http"

    def check(self, target, session):
        u = urlparse(target if "://" in target else f"http://{target}")
        domain = (u.hostname or target).lower()
        if domain.startswith("www."):
            domain = domain[4:]
        issues = []

        txts = _dns_txt(domain)
        if txts is None:
            return Result(module=self.name, target=target, confirmed=False,
                          severity=self.severity,
                          evidence=f"DNS query failed for {domain} (DoH and dig both unreachable) — cannot assess SPF/DMARC/DKIM")
        txts = [_strip(t) for t in txts]

        spf = [t for t in txts if t.lower().startswith("v=spf1")]
        if not spf:
            issues.append(f"missing SPF TXT record for {domain}")
        elif "~all" not in spf[0] and "-all" not in spf[0]:
            issues.append(f"SPF without strict ~all/-all: {spf[0][:80]}")

        dmarc_txts = [_strip(t) for t in (_dns_txt(f"_dmarc.{domain}") or [])]
        dmarc = [t for t in dmarc_txts if t.lower().startswith("v=dmarc1")]
        if not dmarc:
            issues.append(f"missing DMARC at _dmarc.{domain}")
        elif "p=none" in dmarc[0].lower():
            issues.append(f"DMARC p=none (monitor only): {dmarc[0][:80]}")

        dkim_found = None
        for sel in DKIM_SELECTORS:
            vals = [_strip(t) for t in (_dns_txt(f"{sel}._domainkey.{domain}") or [])]
            if any("v=dkim1" in t.lower() or "k=rsa" in t.lower() for t in vals):
                dkim_found = sel
                break
        if not dkim_found:
            issues.append("no DKIM record for common selectors")

        if issues:
            return Result(module=self.name, target=target, confirmed=True,
                          severity=self.severity,
                          evidence=f"domain={domain}: " + "; ".join(issues))
        return Result(module=self.name, target=target, confirmed=False,
                      severity=self.severity,
                      evidence=f"domain={domain}: SPF + DMARC strict + DKIM selector '{dkim_found}' present")
