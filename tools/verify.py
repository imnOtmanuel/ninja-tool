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
"""One-command self-check for the ninja tool.

Runs:
  1. unittest suite in /root/tools/tests
  2. local-server smoke test of ninja_absorb (headers + depth + route fetch)
  3. live probe through Tor via ninja_scan.py --tor (only if Tor is up)

Exit code 0 iff all checks pass.
"""
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

TOOLS = Path(TOOLS_ROOT + "")


def run(cmd, **kw):
    p = subprocess.run(cmd, capture_output=True, text=True, **kw)
    return p.returncode, p.stdout, p.stderr


def check(name, ok, detail=""):
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" — {detail}" if detail else ""))
    return ok


def tor_is_up() -> bool:
    try:
        with socket.create_connection(("127.0.0.1", 9050), timeout=1.0):
            return True
    except OSError:
        return False


def main() -> int:
    results = []

    # 1. unit tests
    rc, out, err = run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-q"],
                       cwd=str(TOOLS))
    results.append(check("unit tests", rc == 0, out.strip().splitlines()[-1] if out.strip() else err.strip()[:120]))

    # 1b. attack layer unit tests
    rc, out, err = run([sys.executable, "-m", "unittest", "discover", "-s", TOOLS_ROOT + "/attack/tests", "-q"],
                       cwd=TOOLS_ROOT + "/attack")
    results.append(check("attack tests", rc == 0, out.strip().splitlines()[-1] if out.strip() else err.strip()[:120]))

    # 2. local server smoke test
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        srv_src = td / "srv.py"
        srv_src.write_text(
            "from http.server import BaseHTTPRequestHandler, HTTPServer\n"
            "class H(BaseHTTPRequestHandler):\n"
            "    def do_GET(self):\n"
            "        if self.path == '/':\n"
            "            b = b'<html><script src=\"/app.js\"></script></html>'\n"
            "            self.send_response(200); self.send_header('Content-Type','text/html')\n"
            "            self.send_header('Content-Length', str(len(b))); self.end_headers(); self.wfile.write(b)\n"
            "        elif self.path == '/app.js':\n"
            "            b = b'fetch(\"/api/x\");'\n"
            "            self.send_response(200); self.send_header('Content-Type','application/javascript')\n"
            "            self.send_header('Content-Length', str(len(b))); self.end_headers(); self.wfile.write(b)\n"
            "        else:\n"
            "            self.send_response(404); self.end_headers()\n"
            "    def log_message(self, *a): pass\n"
            "HTTPServer(('127.0.0.1', 8799), H).serve_forever()\n"
        )
        srv = subprocess.Popen([sys.executable, str(srv_src)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            time.sleep(0.7)
            (td / "scope.json").write_text('{"allowed_hosts": ["127.0.0.1"], "stealth": {"min_delay_sec": 0.02, "max_delay_sec": 0.05, "user_agent": "t"}}')
            (td / "ninja_feed.jsonl").write_text('{"target":"http://127.0.0.1:8799","tool":"httpx"}\n')
            rc, out, err = run([sys.executable, str(TOOLS / "modules/ninja_absorb.py"),
                                "--run-dir", str(td), "--scope", str(td / "scope.json"), "--depth", "1"])
            feed = (td / "ninja_feed.jsonl").read_text()
            ok = rc == 0 and "passive_js_route" in feed and "passive_js_route_fetch" in feed
            results.append(check("local absorb smoke", ok, "route + fetch recorded" if ok else (out + err)[-160:]))
        finally:
            srv.terminate()
            try: srv.wait(timeout=2)
            except Exception: srv.kill()

    # 2b. attack framework smoke (local mock: TRACE enabled -> confirmed)
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        srv_src = td / "atk_srv.py"
        srv_src.write_text(
            "from http.server import BaseHTTPRequestHandler, HTTPServer\n"
            "class H(BaseHTTPRequestHandler):\n"
            "    def do_GET(self):\n"
            "        b = b'ok'\n"
            "        self.send_response(200); self.send_header('Allow','GET, TRACE')\n"
            "        self.send_header('Content-Length', str(len(b))); self.end_headers(); self.wfile.write(b)\n"
            "    def log_message(self, *a): pass\n"
            "HTTPServer(('127.0.0.1', 8797), H).serve_forever()\n"
        )
        srv = subprocess.Popen([sys.executable, str(srv_src)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            time.sleep(0.5)
            (td / "scope.json").write_text('{"allowed_hosts": ["127.0.0.1"]}')
            rc, out, err = run([sys.executable, str(TOOLS / "attack/runner.py"),
                                "--targets", "http://127.0.0.1:8797",
                                "--scope", str(td / "scope.json"),
                                "--module", "http_trace_enabled",
                                "--feed", str(td / "feed.jsonl")])
            ok = rc == 0 and "CONFIRMED" in out
            results.append(check("attack framework smoke", ok, out.strip().splitlines()[0] if out.strip() else err.strip()[-120:]))
        finally:
            srv.terminate()
            try: srv.wait(timeout=2)
            except Exception: srv.kill()

    # 3. live Tor probe (only if Tor is up)
    if tor_is_up():
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            (td / "scope.json").write_text('{"allowed_hosts": ["example.com"], "stealth": {"min_delay_sec": 0.1, "max_delay_sec": 0.2, "user_agent": "t"}}')
            (td / "ninja_feed.jsonl").write_text('{"target":"https://example.com","tool":"httpx"}\n')
            rc, out, err = run([sys.executable, str(TOOLS / "modules/ninja_absorb.py"),
                                "--run-dir", str(td), "--scope", str(td / "scope.json"), "--tor", "--depth", "0"],
                               )
            # require a real fetch: example.com through Tor must yield header_alerts >= 1
            try:
                import json as _json
                summary = _json.loads(out.strip().splitlines()[-1])
                ok = rc == 0 and summary.get("targets", 0) >= 1 and summary.get("header_alerts", 0) >= 1
                detail = f"targets={summary.get('targets')} alerts={summary.get('header_alerts')}"
            except Exception as e:
                ok = False
                detail = f"parse failed: {e}; out={out[-120:]}"
            results.append(check("tor egress fetch", ok, detail))
    else:
        print("[SKIP] tor egress fetch — Tor not listening on 127.0.0.1:9050")

    passed = sum(1 for r in results if r)
    print(f"\n{passed}/{len(results)} checks passed")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
