"""TTL via raw socket when the capability exists; otherwise None.

In proot there is no CAP_NET_RAW and no raw socket, so this falls back to
None and the heuristic simply does not see TTL. Outside proot (or with the
capability granted) it opens a raw TCP socket, sends a SYN, and reads the
returned TTL from the IP header. Not a general-purpose tool; just enough to
feed Hop.ttl when possible.
"""
import socket
import struct

def get_ttl(host, port=443, timeout=2.0):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
    except (PermissionError, OSError):
        return None
    try:
        s.settimeout(timeout)
        dest = socket.gethostbyname(host)
        # IP header: version/ihl, tos, total len, id, flags/frag, ttl, proto, cksum, src, dst
        iph = struct.pack("!BBHHHBBH4s4s",
                          0x45, 0, 40, 0, 0, 64, socket.IPPROTO_TCP, 0,
                          socket.inet_aton("0.0.0.0"), socket.inet_aton(dest))
        tcph = struct.pack("!HHLLBBHHH",
                           12345, port, 0, 0, 0x50, 0x02, 1024, 0, 0)
        s.sendto(iph + tcph, (dest, 0))
        while True:
            data, addr = s.recvfrom(4096)
            if addr[0] != dest:
                continue
            ihl = (data[0] & 0x0f) * 4
            ttl = data[ihl - 6]  # TTL field in IP header
            return ttl
    except (OSError, socket.timeout):
        return None
    finally:
        s.close()
