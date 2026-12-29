"""Minimal scoped HTTP forward proxy with capture, plus replay.

Plain HTTP only. HTTPS CONNECT is refused with a clear message: TLS
interception needs a CA and its own trust story — not built here.
"""
import json
import threading
import urllib.request
import urllib.error
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import urlparse

sys_path_note = None


class CaptureLog:
    def __init__(self, path: Path):
        self.path = path
        self.lock = threading.Lock()
        path.parent.mkdir(parents=True, exist_ok=True)

    def write(self, rec: dict):
        with self.lock:
            with self.path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(rec) + "\n")


def make_handler(scope_mod, scope: dict, capture: CaptureLog):
    class Handler(BaseHTTPRequestHandler):
        def _deny(self, host):
            body = f"scope: {host} not in allowed_hosts".encode()
            self.send_response(403)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _forward(self, method):
            url = self.path
            if not url.startswith("http"):
                url = "http://" + self.headers.get("Host", "") + url
            u = urlparse(url)
            host = (u.hostname or "").lower()
            if not scope_mod.host_in_scope(host, scope):
                return self._deny(host)
            length = int(self.headers.get("Content-Length", "0") or "0")
            body = self.rfile.read(length) if length else None
            hdrs = {k: v for k, v in self.headers.items()
                    if k.lower() not in ("host", "proxy-connection", "connection")}
            req = urllib.request.Request(url, data=body, headers=hdrs, method=method)
            try:
                with urllib.request.urlopen(req, timeout=15) as r:
                    status = r.status
                    rbody = r.read(262144)
                    rhdrs = dict(r.headers.items())
            except urllib.error.HTTPError as e:
                status = e.code
                rbody = b""
                rhdrs = dict(e.headers.items()) if e.headers else {}
            except Exception as e:
                status = 502
                rbody = f"proxy error: {e}".encode()
                rhdrs = {"Content-Type": "text/plain"}
            capture.write({
                "method": method,
                "url": url,
                "req_headers": hdrs,
                "req_body_len": len(body) if body else 0,
                "status": status,
                "resp_headers": {k.lower(): v for k, v in rhdrs.items()},
                "resp_body_prefix": rbody[:2048].decode("utf-8", errors="ignore"),
            })
            self.send_response(status)
            for k, v in rhdrs.items():
                if k.lower() in ("content-length", "transfer-encoding", "connection"):
                    continue
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(rbody)))
            self.end_headers()
            self.wfile.write(rbody)

        def do_GET(self): self._forward("GET")
        def do_POST(self): self._forward("POST")
        def do_HEAD(self): self._forward("HEAD")
        def do_PUT(self): self._forward("PUT")

        def do_CONNECT(self):
            body = b"CONNECT/TLS interception not implemented in this build"
            self.send_response(501)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass
    return Handler


def serve(listen: str, scope_mod, scope: dict, out_path: Path):
    host, _, port = listen.partition(":")
    capture = CaptureLog(out_path)
    srv = HTTPServer((host, int(port)), make_handler(scope_mod, scope, capture))
    print(f"proxy listening on {host}:{port}, capture -> {out_path}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("proxy stopped")


def replay(capture_path: Path, scope_mod, scope: dict) -> int:
    sent = 0
    for line in capture_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        rec = json.loads(line)
        u = urlparse(rec.get("url", ""))
        host = (u.hostname or "").lower()
        if not scope_mod.host_in_scope(host, scope):
            print(f"[SKIP] out of scope: {rec.get('url')}")
            continue
        req = urllib.request.Request(rec["url"], method=rec.get("method", "GET"),
                                     headers=rec.get("req_headers") or {})
        try:
            with urllib.request.urlopen(req, timeout=15) as r:
                print(f"[REPLAY] {req.get_method()} {rec['url']} -> {r.status} (was {rec.get('status')})")
            sent += 1
        except urllib.error.HTTPError as e:
            print(f"[REPLAY] {req.get_method()} {rec['url']} -> {e.code} (was {rec.get('status')})")
            sent += 1
        except Exception as e:
            print(f"[REPLAY] {req.get_method()} {rec['url']} -> error: {e}")
    return 0


def render_html(capture_path: Path) -> Path:
    """Render proxy.jsonl into a single-file proxy.html (Burp-style table)."""
    import html as _html
    rows = []
    for line in Path(capture_path).read_text(encoding="utf-8", errors="ignore").splitlines():
        if not line.strip():
            continue
        try:
            r = json.loads(line)
        except json.JSONDecodeError:
            continue
        m = _html.escape(str(r.get("method", "")))
        u = _html.escape(str(r.get("url", "")))
        st = int(r.get("status") or 0)
        st_cls = "sev-high" if st >= 500 else "sev-medium" if st >= 400 else "sev-low"
        body = _html.escape(str(r.get("resp_body_prefix", ""))[:400])
        rows.append(
            f"<tr><td>{m}</td><td><span class='{st_cls}'>{st}</span></td>"
            f"<td>{u}</td><td><pre>{body}</pre></td></tr>"
        )
    page = f"""<!doctype html>
<html><head><meta charset="utf-8"><title>Proxy capture: {_html.escape(str(capture_path))}</title>
<style>
body{{font-family:system-ui,sans-serif;margin:2rem;background:#fafafa;color:#222}}
table{{border-collapse:collapse;width:100%;background:#fff}}
th,td{{border:1px solid #ddd;padding:.4rem .6rem;text-align:left;vertical-align:top;font-size:.85rem}}
th{{background:#f0f0f0}} pre{{margin:0;white-space:pre-wrap;word-break:break-all;font-size:.78rem}}
.sev-high{{color:#c00;font-weight:bold}} .sev-medium{{color:#b80}} .sev-low{{color:#555}}
</style></head><body>
<h1>Proxy capture</h1>
<p>Source: <code>{_html.escape(str(capture_path))}</code> · flows: {len(rows)}</p>
<table><thead><tr><th>Method</th><th>Status</th><th>URL</th><th>Response (prefix)</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table>
</body></html>"""
    out = Path(capture_path).with_suffix(".html")
    out.write_text(page, encoding="utf-8")
    return out
