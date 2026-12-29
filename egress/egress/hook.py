"""Integration hooks: route existing tool HTTP through ProxyTransport.

Two entry points:
  - build_opener_with_egress(config) -> urllib opener using egress
  - patch_requests(session, config)  -> requests.Session using egress

Scope + limits, stated plainly:
  - This tunnels *plain HTTP* bytes. It does NOT perform TLS on the
    destination side. Requests to https:// URLs are refused with a clear
    error: send them through egress.probe.probe_https (which does TLS over
    the SOCKS5 tunnel) or do TLS in the caller above this transport.
  - The kill switch governs every send: no healthy route => NoRouteError.
"""
import io
import urllib.request
from .transport import ProxyTransport
from .killswitch import KillSwitch

def _parse_status_line(head):
    """Return (status_int, headers_dict) from an HTTP head. Never raises.

    status is 0 if the first line is not a parseable HTTP status line.
    """
    text = head.decode("latin-1", "replace")
    lines = text.split("\r\n")
    status = 0
    if lines and lines[0].startswith("HTTP/"):
        parts = lines[0].split()
        if len(parts) >= 2:
            try:
                status = int(parts[1])
            except ValueError:
                status = 0
    headers = {}
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            headers[k.strip()] = v.strip()
    return status, headers

class EgressHandler(urllib.request.HTTPHandler):
    def __init__(self, transport):
        super().__init__()
        self.transport = transport

    def http_open(self, req):
        return self._send(req, "http")

    def https_open(self, req):
        raise urllib.error.URLError(
            "egress hook does not do TLS on the destination; "
            "use egress.probe.probe_https for https URLs")

    def _send(self, req, scheme):
        host = req.host
        port = req.port or 80
        path = req.selector or "/"
        hdrs = dict(req.header_items())
        hdrs.setdefault("Host", host)
        hdrs["Connection"] = "close"
        lines = [f"{req.get_method()} {path} HTTP/1.1"]
        lines += [f"{k}: {v}" for k, v in hdrs.items()]
        body = req.data or b""
        if body:
            lines.append(f"Content-Length: {len(body)}")
        payload = ("\r\n".join(lines) + "\r\n\r\n").encode() + body
        raw = self.transport.send(host, port, payload)
        head, _, rest = raw.partition(b"\r\n\r\n")
        status, hdrs_out = _parse_status_line(head)
        if status == 0:
            raise urllib.error.HTTPError(
                req.full_url, 0, "unparseable response from target",
                {}, io.BytesIO(raw))
        class _Resp:
            def __init__(self, raw_bytes, st, h):
                self._raw = io.BytesIO(raw_bytes)
                self.status = self.code = st
                self.headers = h
            def read(self, n=-1): return self._raw.read(n)
            def close(self): pass
            def info(self): return self.headers
        return _Resp(rest, status, hdrs_out)

def build_opener_with_egress(config):
    ks = KillSwitch(allow_direct=config.allow_direct)
    ks.set_routes(config.proxies)
    t = ProxyTransport(ks, timeout=config.timeout)
    return urllib.request.build_opener(EgressHandler(t))

def patch_requests(session, config):
    """Install an adapter that sends plain-HTTP requests through egress.

    https:// requests raise ValueError: this hook does not terminate TLS.
    """
    import requests
    ks = KillSwitch(allow_direct=config.allow_direct)
    ks.set_routes(config.proxies)
    t = ProxyTransport(ks, timeout=config.timeout)

    class EgressAdapter(requests.adapters.HTTPAdapter):
        def send(self, request, **kw):
            if request.url.startswith("https://"):
                raise ValueError(
                    "egress hook does not terminate TLS; use probe_https for "
                    "https targets or route at a lower layer")
            host = request.url.split("://", 1)[1].split("/", 1)[0]
            path = "/" + request.path_url.lstrip("/") if request.path_url else "/"
            lines = [f"{request.method} {path} HTTP/1.1"]
            for k, v in request.headers.items():
                if k.lower() in ("connection", "content-length", "host"):
                    continue
                lines.append(f"{k}: {v}")
            lines.append(f"Host: {host}")
            lines.append("Connection: close")
            body = request.body or b""
            if not isinstance(body, bytes):
                body = body.encode()
            if body:
                lines.append(f"Content-Length: {len(body)}")
            payload = ("\r\n".join(lines) + "\r\n\r\n").encode() + body
            raw = t.send(host, 80, payload, timeout=config.timeout)
            head, _, body_out = raw.partition(b"\r\n\r\n")
            status, hdrs = _parse_status_line(head)
            resp = requests.Response()
            resp.status_code = status
            resp._content = body_out
            resp.url = request.url
            resp.request = request
            for k, v in hdrs.items():
                resp.headers[k] = v
            # follow up to 5 redirects, cross-host safe (new host goes
            # through the same transport, so kill switch still governs)
            hops = 0
            while status in (301, 302, 303, 307, 308) and hops < 5:
                loc = hdrs.get("Location") or hdrs.get("location")
                if not loc:
                    break
                if loc.startswith("https://"):
                    # we do not terminate TLS on destination; stop and hand
                    # the 3xx back to the caller
                    break
                next_url = loc if loc.startswith("http://") else (
                    request.url.split("://", 1)[0] + "://" +
                    request.url.split("://", 1)[1].split("/", 1)[0] +
                    (loc if loc.startswith("/") else "/" + loc))
                nhost = next_url.split("://", 1)[1].split("/", 1)[0]
                npath = "/" + next_url.split("://", 1)[1].split("/", 1)[1] \
                        if "/" in next_url.split("://", 1)[1] else "/"
                nlines = [f"GET {npath} HTTP/1.1", f"Host: {nhost}",
                          "Connection: close"]
                npayload = ("\r\n".join(nlines) + "\r\n\r\n").encode()
                nraw = t.send(nhost, 80, npayload, timeout=config.timeout)
                nhead, _, nbody = nraw.partition(b"\r\n\r\n")
                status, hdrs = _parse_status_line(nhead)
                resp.status_code = status
                resp._content = nbody
                resp.url = next_url
                for k, v in hdrs.items():
                    resp.headers[k] = v
                hops += 1
            return resp

    session.mount("http://", EgressAdapter())
    session.mount("https://", EgressAdapter())
    return session
