"""JS bundle DOM-XSS taint candidate scan (source->sink proximity heuristic).

Fetches the page + JS bundles, searches for DOM-XSS source patterns
(location.hash, location.search, document.URL, etc.) that appear near a
dangerous sink (innerHTML, eval, document.write, ...) within a character
window. Reports candidates as a heuristic — NOT a confirmed XSS.

Non-destructive: GET only.
"""
import re
import sys
from pathlib import Path
from urllib.parse import urljoin, urlparse
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from base import AttackModule, Result

SCRIPT_RE = re.compile(
    r'(?:<script[^>]+src|<link[^>]+href)=["\']([^"\']+\.js(?:\?[^"\']*)?)["\']',
    re.IGNORECASE,
)

# DOM-XSS sources
SOURCES = [
    ("location.hash", re.compile(r"location\s*\.\s*hash\b")),
    ("location.search", re.compile(r"location\s*\.\s*search\b")),
    ("location.href", re.compile(r"location\s*\.\s*href\b")),
    ("document.URL", re.compile(r"document\s*\.\s*URL\b")),
    ("document.referrer", re.compile(r"document\s*\.\s*referrer\b")),
    ("window.name", re.compile(r"window\s*\.\s*name\b")),
    ("postMessage data", re.compile(r"\b(event|e|evt|msg)\s*\.\s*data\b")),
    ("URLSearchParams", re.compile(r"new\s+URLSearchParams\b")),
]

# dangerous sinks
SINKS = [
    ("innerHTML", re.compile(r"\.\s*innerHTML\b")),
    ("outerHTML", re.compile(r"\.\s*outerHTML\b")),
    ("document.write", re.compile(r"document\s*\.\s*write(ln)?\s*\(")),
    ("eval", re.compile(r"\beval\s*\(")),
    ("Function()", re.compile(r"new\s+Function\s*\(")),
    ("setTimeout(string)", re.compile(r"setTimeout\s*\(\s*[\"']")),
    ("insertAdjacentHTML", re.compile(r"insertAdjacentHTML\s*\(")),
    ("jQuery .html()", re.compile(r"\.\s*html\s*\(")),
    ("dangerouslySetInnerHTML", re.compile(r"dangerouslySetInnerHTML")),
    ("location =", re.compile(r"(window\s*\.\s*)?location\s*=\s*")),
]

WINDOW = 400  # characters between source and sink to consider a candidate
MAX_BUNDLES = 5
MAX_BUNDLE_BYTES = 4 * 1024 * 1024


class ApiJsBundleTaint(AttackModule):
    name = "api_js_bundle_taint"
    cve = None
    severity = "medium"
    applies_to = ()
    kind = "http"

    def check(self, target, session):
        base = target.rstrip("/")
        host = urlparse(base).netloc.lower()
        st, _h, html = session.get(base + "/")
        if st != 200 or not html:
            return Result(module=self.name, target=target, confirmed=False,
                          severity=self.severity, evidence="root HTML unavailable")
        scripts = SCRIPT_RE.findall(html)
        if not scripts:
            return Result(module=self.name, target=target, confirmed=False,
                          severity=self.severity,
                          evidence="no <script src=*.js> bundles referenced")
        candidates = []
        bundles = 0
        for src in scripts[:MAX_BUNDLES]:
            b = urljoin(base + "/", src)
            if urlparse(b).netloc.lower() != host:
                continue
            bst, _bh, body = session.get(b)
            if bst != 200 or not body:
                continue
            bundles += 1
            if len(body) > MAX_BUNDLE_BYTES:
                body = body[:MAX_BUNDLE_BYTES]
            # find source positions
            for s_name, s_re in SOURCES:
                for sm in s_re.finditer(body):
                    sp = sm.start()
                    # check whether a sink occurs within WINDOW chars
                    lo = max(0, sp - WINDOW)
                    hi = min(len(body), sp + WINDOW)
                    chunk = body[lo:hi]
                    for k_name, k_re in SINKS:
                        if k_re.search(chunk):
                            snippet = body[max(0, sp - 40):min(len(body), sp + 80)].replace("\n", " ")[:140]
                            candidates.append((s_name, k_name, snippet))
                            break  # one sink match per source is enough
                    if len(candidates) >= 10:
                        break
                if len(candidates) >= 10:
                    break
            if len(candidates) >= 10:
                break

        if candidates:
            # dedupe by (source, sink)
            seen = set()
            uniq = []
            for c in candidates:
                k = (c[0], c[1])
                if k in seen:
                    continue
                seen.add(k)
                uniq.append(c)
            ev = f"{bundles} bundle(s); {len(uniq)} source->sink candidate(s): " + \
                 "; ".join(f"{s}->{k}" for s, k, _ in uniq[:6])
            return Result(module=self.name, target=target, confirmed=True,
                          severity=self.severity, evidence=ev)
        return Result(module=self.name, target=target, confirmed=False,
                      severity=self.severity,
                      evidence=f"{bundles} bundle(s) fetched; no source->sink proximity within {WINDOW} chars")
