"""HTTPS/HTTP fetch over SOCKS5, returning status, headers, body.

This is the reusable fetch that probe/batch/ninja_absorb can share. Unlike
hook.py (which tunnels raw HTTP bytes and cannot do TLS), this does the
SOCKS5 handshake, then TLS (or plain HTTP) to the destination, so https://
works. Headers come back lowercased for consistency with ninja_absorb.
"""
import socket
import ssl
from urllib.parse import urlparse
from .socks5 import socks5_connect

def fetch(url, route, timeout=10.0, max_body=262144):
    """Fetch url through route (a ProxySpec). Returns (status, headers, body).

    status is 0 on connection failure; headers is a lowercased dict; body is
    str (decoded utf-8 replace), truncated to max_body.
    """
    u = urlparse(url)
    host = u.hostname or ""
    scheme = (u.scheme or "http").lower()
    port = u.port or (443 if scheme == "https" else 80)
    path = u.path or "/"
    if u.query:
        path += "?" + u.query
    try:
        raw = socks5_connect(route.host, route.port, host, port,
                             username=route.username, password=route.password,
                             timeout=timeout)
    except Exception:
        return 0, {}, ""
    tls = None
    try:
        if scheme == "https":
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            tls = ctx.wrap_socket(raw, server_hostname=host)
            sock = tls
        else:
            sock = raw
        req = (f"GET {path} HTTP/1.1\r\nHost: {host}\r\n"
               f"User-Agent: NinjaAbsorb/1.2\r\nConnection: close\r\n\r\n").encode()
        sock.settimeout(timeout)
        sock.sendall(req)
        data = b""
        while len(data) < max_body + 65536:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
        head, _, body = data.partition(b"\r\n\r\n")
        lines = head.decode("latin-1", "replace").split("\r\n")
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
                headers[k.strip().lower()] = v.strip()
        return status, headers, body[:max_body].decode("utf-8", errors="ignore")
    except Exception:
        return 0, {}, ""
    finally:
        try:
            if tls is not None:
                tls.close()
        except Exception:
            pass
        try:
            raw.close()
        except Exception:
            pass
