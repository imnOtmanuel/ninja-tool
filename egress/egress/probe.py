"""Live probe: HTTPS over SOCKS5, collect status + peer cert CN/SAN.

Cert extraction: ssl with CERT_NONE returns {} from getpeercert(), so we pull
the DER via getpeercert(binary_form=True) and decode it with the stdlib
cryptography-free path: ssl.DER_cert_to_PEM_cert + a tiny ASN.1 subject/SAN
scanner. No third-party deps.
"""
import base64
import json
import os
import re
import socket
import ssl
from .socks5 import socks5_connect
from .heuristics import Hop

def _load_asn_map(path="asn_map.json"):
    if not os.path.exists(path):
        return {}
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)

def _asn_for(ip, asn_map):
    best = None
    parts = ip.split(".")
    if len(parts) != 4:
        return None
    try:
        ip_int = (int(parts[0]) << 24) | (int(parts[1]) << 16) | \
                 (int(parts[2]) << 8) | int(parts[3])
    except ValueError:
        return None
    for prefix, asn in asn_map.items():
        try:
            net, length = prefix.split("/")
            np = net.split(".")
            n_int = (int(np[0]) << 24) | (int(np[1]) << 16) | \
                    (int(np[2]) << 8) | int(np[3])
            mask = (0xFFFFFFFF << (32 - int(length))) & 0xFFFFFFFF
            if (ip_int & mask) == (n_int & mask):
                if best is None or int(length) > best[0]:
                    best = (int(length), asn)
        except (ValueError, IndexError):
            continue
    return best[1] if best else None

def _read_tlv(buf, pos):
    """Return (tag, value_bytes, next_pos) for one DER TLV at pos."""
    tag = buf[pos]; pos += 1
    ln = buf[pos]; pos += 1
    if ln & 0x80:
        n = ln & 0x7f
        ln = int.from_bytes(buf[pos:pos + n], "big")
        pos += n
    val = buf[pos:pos + ln]
    return tag, val, pos + ln

def _parse_name(buf):
    """Parse an X.509 Name (SEQUENCE OF SET OF SEQUENCE{OID, value}).

    Returns the commonName if present, else None.
    """
    cn = None
    try:
        tag, val, _ = _read_tlv(buf, 0)
        if tag != 0x30:
            return None
        pos = 0
        while pos < len(val):
            stag, sval, pos = _read_tlv(val, pos)
            if stag != 0x31:
                continue
            spos = 0
            while spos < len(sval):
                atag, aval, spos = _read_tlv(sval, spos)
                if atag != 0x30:
                    continue
                apos = 0
                otag, oval, apos = _read_tlv(aval, apos)
                vtag, vval, _ = _read_tlv(aval, apos)
                if oval == b"\x55\x04\x03":  # 2.5.4.3 commonName
                    try:
                        cn = vval.decode("utf-8", "replace")
                    except Exception:
                        pass
    except (IndexError, ValueError):
        return None
    return cn

def _decode_cert(der):
    """Walk TBSCertificate: version, serial, sigalg, issuer, validity, subject."""
    cn = None
    san = []
    try:
        tag, cert_body, _ = _read_tlv(der, 0)
        if tag != 0x30:
            return None, []
        tag, tbs, _ = _read_tlv(cert_body, 0)
        if tag != 0x30:
            return None, []
        pos = 0
        # optional version [0]
        tag, val, pos = _read_tlv(tbs, pos)
        if tag == 0xa0:
            tag, val, pos = _read_tlv(tbs, pos)  # serial
        else:
            tag, val, pos = _read_tlv(tbs, pos)  # serial (version absent)
        tag, val, pos = _read_tlv(tbs, pos)      # signature alg
        issuer_tag, issuer_bytes, pos = _read_tlv(tbs, pos)
        tag, val, pos = _read_tlv(tbs, pos)      # validity
        subject_tag, subject_bytes, pos = _read_tlv(tbs, pos)
        cn = _parse_name(bytes([subject_tag]) + _encode_len(len(subject_bytes)) + subject_bytes)
        # extensions live in [3] near the end; scan for SAN OID 06 03 55 1d 11
        san_oid = b"\x06\x03\x55\x1d\x11"
        i = tbs.find(san_oid)
        if i != -1:
            blob = tbs[i:i + 4096]
            q = 0
            while True:
                q = blob.find(b"\x82", q)
                if q == -1 or q + 1 >= len(blob):
                    break
                ln = blob[q + 1]
                if 1 <= ln <= 253 and q + 2 + ln <= len(blob):
                    s = blob[q + 2:q + 2 + ln]
                    if all(0x20 <= b < 0x7f for b in s):
                        san.append(s.decode("ascii"))
                q += 2 + max(ln, 1)
    except (IndexError, ValueError):
        return cn, san
    return cn, san

def _encode_len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b

def probe_https(route, host, port=443, path="/", timeout=10.0,
                asn_map=None):
    asn_map = asn_map or {}
    raw = socks5_connect(route.host, route.port, host, port,
                         username=route.username, password=route.password,
                         timeout=timeout)
    tls = None
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        tls = ctx.wrap_socket(raw, server_hostname=host)
        der = tls.getpeercert(binary_form=True) or b""
        cn, san = _decode_cert(der) if der else (None, [])
        req = (f"GET {path} HTTP/1.1\r\nHost: {host}\r\n"
               f"Connection: close\r\nUser-Agent: egress-probe/0.1\r\n\r\n").encode()
        tls.sendall(req)
        head = b""
        while b"\r\n\r\n" not in head and len(head) < 65536:
            b = tls.recv(4096)
            if not b:
                break
            head += b
        status = None
        banner = None
        head_text = head.decode("latin-1", "replace")
        head_lines = head_text.split("\r\n")
        first = head_lines[0] if head_lines else ""
        if first.startswith("HTTP/"):
            parts = first.split()
            if len(parts) >= 2:
                try:
                    status = int(parts[1])
                except ValueError:
                    pass
        location = None
        for ln in head_lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                lk = k.strip().lower()
                if lk == "server" and banner is None:
                    banner = v.strip()
                elif lk == "location" and location is None:
                    location = v.strip()
        try:
            resolved = socket.gethostbyname(host)
        except OSError:
            resolved = "unresolved"
        from .ttl import get_ttl
        ttl = get_ttl(host, port)
        return Hop(url_host=host, resolved_ip=resolved,
                   asn=_asn_for(resolved, asn_map), ttl=ttl,
                   cert_cn=cn, cert_san=san, banner=banner, status=status, location=location)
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
