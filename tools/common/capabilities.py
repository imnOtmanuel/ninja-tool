import os, shutil, socket
def _which(n): return bool(shutil.which(n))
def _port(h, p, t=0.5):
    try:
        with socket.create_connection((h, p), timeout=t): return True
    except OSError: return False
def _net(t=3.0):
    try:
        s = socket.create_connection(("1.1.1.1", 443), timeout=t); s.close(); return True
    except OSError: return False
def _raw():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP); s.close(); return True
    except (PermissionError, OSError): return False
def detect():
    return {"python": True, "nuclei": _which("nuclei"), "httpx": _which("httpx"),
            "nmap": _which("nmap"), "tor": _port("127.0.0.1", 9050),
            "internet": _net(), "raw_socket_ttl": _raw(),
            "apache_lab": os.path.exists("/opt/apache-2.4.49/bin/httpd"),
            "nginx_lab": os.path.exists("/opt/nginx-1.13/sbin/nginx")}
def summary():
    c = detect()
    return "\n".join(f"  [{'ok' if v else 'no'}] {k}" for k, v in c.items()), c
if __name__ == "__main__":
    t, _ = summary(); print("capabilities:\n" + t)
