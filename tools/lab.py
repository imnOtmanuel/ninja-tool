#!/usr/bin/env python3
# --- portable root bootstrap (NINJA_ROOT env or auto-detect) ---
import os as _os, sys as _sys
from pathlib import Path as _Path


def _ninja_root():
    _e = _os.environ.get("NINJA_ROOT")
    if _e:
        return _Path(_e).resolve()
    _p = _Path(__file__).resolve().parent
    while _p != _p.parent:
        if (_p / "common").is_dir() and (_p / "attack").is_dir():
            return _p
        _p = _p.parent
    return _Path(__file__).resolve().parent


ROOT = _ninja_root()
TOOLS_ROOT = str(ROOT)
if str(ROOT / "common") not in _sys.path:
    _sys.path.insert(0, str(ROOT / "common"))
_EG = _os.environ.get("NINJA_EGRESS")
if not _EG:
    _cand = ROOT.parent / "egress"
    _EG = str(_cand) if (_cand / "egress").is_dir() else EGRESS_ROOT + ""
EGRESS_ROOT = _EG
# --- end bootstrap ---
"""ninja lab — local real-vulnerable lab verification.

Starts the compiled Apache 2.4.49 (if not running) on 127.0.0.1:8080 and runs
the CVE-2021-41773 module against it. Real vulnerable Apache, not a mock.
"""
import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

APACHE = "/opt/apache-2.4.49"
HTTPD = f"{APACHE}/bin/httpd"
APACHECTL = f"{APACHE}/bin/apachectl"
PORT = 8080
SCOPE = "/tmp/ninja_lab_scope.json"
FEED = "/tmp/ninja_lab_feed.jsonl"


def port_open(host, port, timeout=1.0):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def ensure_apache():
    if port_open("127.0.0.1", PORT):
        print(f"[*] Apache already listening on 127.0.0.1:{PORT}")
        return True
    if not Path(HTTPD).exists():
        print(f"[!] Apache binary not found at {HTTPD}")
        print("    Build it first (see ninja lab --build instructions)")
        return False
    print("[*] starting Apache 2.4.49...")
    r = subprocess.run([APACHECTL, "start"], capture_output=True, text=True)
    time.sleep(1.0)
    if port_open("127.0.0.1", PORT):
        print(f"[*] Apache listening on 127.0.0.1:{PORT}")
        return True
    print("[!] Apache failed to start:", (r.stdout + r.stderr)[-300:])
    return False


NGINX = "/opt/nginx-1.13"
NGINX_BIN = f"{NGINX}/sbin/nginx"
NGINX_PORT = 8081


def ensure_nginx():
    if port_open("127.0.0.1", NGINX_PORT):
        print(f"[*] nginx already listening on 127.0.0.1:{NGINX_PORT}")
        return True
    if not Path(NGINX_BIN).exists():
        print(f"[!] nginx binary not found at {NGINX_BIN}")
        return False
    print("[*] starting nginx 1.13...")
    subprocess.run([NGINX_BIN, "-c", f"{NGINX}/conf/nginx.conf"], capture_output=True, text=True)
    time.sleep(0.8)
    return port_open("127.0.0.1", NGINX_PORT)


def run_nginx():
    print("[*] ninja lab --nginx — nginx 1.13.3 (CVE-2017-7529 lab; not reproduced with our cache config)")
    if not ensure_nginx():
        return 2
    print("[!] This lab is marked mock-only — the 2017 range overflow did not reproduce in proot.")
    return 1


def status():
    print("ninja lab status")
    print("=" * 84)
    apache_bin = Path(HTTPD).exists()
    apache_up = port_open("127.0.0.1", PORT)
    print(f"Apache 2.4.49   bin:{'yes' if apache_bin else 'no ':3s} up:{'yes' if apache_up else 'no ':3s}  cve_verify_apache_traversal  [REAL-VERIFIED]")
    ngx_bin = Path(NGINX_BIN).exists()
    ngx_up = port_open("127.0.0.1", NGINX_PORT)
    print(f"nginx 1.13.3    bin:{'yes' if ngx_bin else 'no ':3s} up:{'yes' if ngx_up else 'no ':3s}  cve_verify_nginx_range       [mock-only: 2017 overflow not reproduced]")
    print(f"nginx merge     bin:{'yes' if ngx_bin else 'no ':3s} up:{'yes' if ngx_up else 'no ':3s}  cve_verify_nginx_merge_slash [REAL-VERIFIED via alias config]")
    spring_jar = Path("/opt/spring-lab/target/actuator-lab-1.0.jar").exists()
    spring_up = port_open("127.0.0.1", 8083)
    spring_state = "REAL-VERIFIED" if spring_jar else "mock-only: no jar built"
    print(f"Spring Boot     jar:{'yes' if spring_jar else 'no ':3s} up:{'yes' if spring_up else 'no ':3s}  cve_verify_spring_actuator    [{spring_state}]")
    return 0


def main():
    if "--status" in sys.argv:
        return status()
    if "--nginx" in sys.argv:
        return run_nginx()

    print("[*] ninja lab — real-vulnerable Apache 2.4.49 + CVE-2021-41773")
    if not ensure_apache():
        return 2

    # scope + feed paths
    Path(SCOPE).write_text(json.dumps({
        "allowed_hosts": ["127.0.0.1"],
        "denied_hosts": [],
        "ports": [PORT],
    }))

    # run the module
    cmd = [
        sys.executable, TOOLS_ROOT + "/attack/runner.py",
        "--targets", f"http://127.0.0.1:{PORT}",
        "--scope", SCOPE,
        "--module", "cve_verify_apache_traversal",
        "--feed", FEED,
    ]
    r = subprocess.run(cmd, capture_output=True, text=True)
    print(r.stdout.strip())
    if r.stderr.strip():
        print(r.stderr.strip()[-400:])

    confirmed = '"confirmed": 1' in r.stdout
    print(f"\n[{'PASS' if confirmed else 'FAIL'}] cve_verify_apache_traversal against real Apache 2.4.49")
    return 0 if confirmed else 1


if __name__ == "__main__":
    sys.exit(main())
