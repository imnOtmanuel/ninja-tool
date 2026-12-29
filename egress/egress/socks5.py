"""Minimal SOCKS5 client: no-auth and user/pass, ATYP domain for DNS-through-proxy."""
import socket
import struct

SOCKS5_VERSION = 0x05
AUTH_NO = 0x00
AUTH_USERPASS = 0x02
AUTH_NONE_ACCEPTABLE = 0xFF
CMD_CONNECT = 0x01
ATYP_IPV4 = 0x01
ATYP_DOMAIN = 0x03
ATYP_IPV6 = 0x04
REPLY_SUCCESS = 0x00

class Socks5Error(Exception):
    """Raised on any SOCKS5 protocol failure."""

def _recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise Socks5Error("peer closed during recv")
        buf += chunk
    return buf

def socks5_connect(proxy_host, proxy_port, dest_host, dest_port,
                   username=None, password=None, timeout=10.0):
    sock = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
    sock.settimeout(timeout)
    try:
        methods = [AUTH_NO]
        if username is not None and password is not None:
            methods.append(AUTH_USERPASS)
        sock.sendall(bytes([SOCKS5_VERSION, len(methods)]) + bytes(methods))
        ver, chosen = _recv_exact(sock, 2)
        if ver != SOCKS5_VERSION:
            raise Socks5Error("bad version in method reply")
        if chosen == AUTH_NONE_ACCEPTABLE:
            raise Socks5Error("proxy rejected all auth methods")
        if chosen == AUTH_USERPASS:
            if username is None or password is None:
                raise Socks5Error("proxy demands auth but none supplied")
            u = username.encode("utf-8")
            p = password.encode("utf-8")
            if len(u) > 255 or len(p) > 255:
                raise Socks5Error("auth field too long")
            sock.sendall(bytes([0x01, len(u)]) + u + bytes([len(p)]) + p)
            auth_ver, status = _recv_exact(sock, 2)
            if auth_ver != 0x01 or status != 0x00:
                raise Socks5Error("proxy auth failed")
        elif chosen != AUTH_NO:
            raise Socks5Error(f"unexpected method {chosen}")
        _send_connect(sock, dest_host, dest_port)
        _read_connect_reply(sock)
        return sock
    except Exception:
        sock.close()
        raise

def _send_connect(sock, dest_host, dest_port):
    if not (0 < dest_port < 65536):
        raise Socks5Error(f"bad port {dest_port}")
    try:
        packed = socket.inet_pton(socket.AF_INET, dest_host)
        atyp, addr = ATYP_IPV4, packed
    except OSError:
        try:
            packed = socket.inet_pton(socket.AF_INET6, dest_host)
            atyp, addr = ATYP_IPV6, packed
        except OSError:
            hb = dest_host.encode("idna") if dest_host.isascii() else dest_host.encode("utf-8")
            if len(hb) > 255:
                raise Socks5Error("domain too long")
            atyp, addr = ATYP_DOMAIN, bytes([len(hb)]) + hb
    req = bytes([SOCKS5_VERSION, CMD_CONNECT, 0x00, atyp]) + addr + struct.pack(">H", dest_port)
    sock.sendall(req)

def _read_connect_reply(sock):
    ver, rep, _rsv, atyp = _recv_exact(sock, 4)
    if ver != SOCKS5_VERSION:
        raise Socks5Error("bad version in connect reply")
    if rep != REPLY_SUCCESS:
        raise Socks5Error(f"connect failed, reply=0x{rep:02x}")
    if atyp == ATYP_IPV4:
        _recv_exact(sock, 4 + 2)
    elif atyp == ATYP_IPV6:
        _recv_exact(sock, 16 + 2)
    elif atyp == ATYP_DOMAIN:
        (ln,) = _recv_exact(sock, 1)
        _recv_exact(sock, ln + 2)
    else:
        raise Socks5Error(f"bad atyp in connect reply: {atyp}")
