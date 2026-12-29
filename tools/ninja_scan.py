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
import argparse
import hashlib
import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse


def write_sha256(file_path: Path) -> str:
    digest = hashlib.sha256(file_path.read_bytes()).hexdigest()
    file_path.with_suffix(file_path.suffix + ".sha256").write_text(f"{digest}  {file_path.name}\n", encoding="utf-8")
    return digest


def load_scope(scope_path: Path) -> dict:
    return json.loads(scope_path.read_text(encoding="utf-8"))


def host_in_scope(target: str, allowed_hosts: list[str]) -> bool:
    parsed = urlparse(target if "://" in target else f"http://{target}")
    host = (parsed.hostname or "").lower()
    return any(host == h.lower() or host.endswith("." + h.lower()) for h in allowed_hosts)


def run_cmd(cmd: list[str], stdin_text: str | None = None, check: bool = True, env: dict | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd,
        input=stdin_text,
        text=True,
        capture_output=True,
        check=check,
        env=env,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Ninja unified authorized scan orchestrator")
    parser.add_argument("--targets", nargs="+", required=True, help="Target URLs or hosts")
    parser.add_argument("--scope", default=TOOLS_ROOT + "/config/scope.json")
    parser.add_argument("--templates", default="/root/nuclei-templates/http/misconfiguration")
    parser.add_argument("--tor", action="store_true", help="Route all traffic through Tor (egress)")
    parser.add_argument("--auth", default=None, help="path to auth JSON for absorb + nuclei (scope-gated)")
    parser.add_argument("--deep", action="store_true", help="Also run pentest/ recon + port scan + CVE lookup on in-scope hosts")
    parser.add_argument("--attack", action="store_true", help="Also run the 37-module attack pass after recon (into the same run dir)")
    parser.add_argument("--ports", default="22,80,443,8080,8443", help="Port list for --deep scanner (default narrow)")
    parser.add_argument("--archive", action="store_true", help="Encrypt run folder with AES-256-CBC")
    parser.add_argument("--prune-verified", action="store_true", help="Prune older plaintext runs with valid SHA-256 archives")
    args = parser.parse_args()

    scope_path = Path(args.scope)
    if not scope_path.exists() and "/" not in args.scope and not args.scope.endswith(".json"):
        _candidate = Path(TOOLS_ROOT + "/config/scopes") / f"{args.scope}.json"
        if _candidate.exists():
            scope_path = _candidate
    if not scope_path.exists():
        print(f"Scope file missing: {scope_path}", file=sys.stderr)
        return 2

    scope = load_scope(scope_path)
    allowed = scope.get("allowed_hosts", [])
    stealth = scope.get("stealth", {})

    in_scope_targets = [t for t in args.targets if host_in_scope(t, allowed)]
    rejected = [t for t in args.targets if t not in in_scope_targets]
    if rejected:
        print(f"[SCOPE BLOCKED] Rejected out-of-scope targets: {', '.join(rejected)}", file=sys.stderr)
    if not in_scope_targets:
        print("[ABORT] No in-scope targets remaining.", file=sys.stderr)
        return 1

    child_env = os.environ.copy()
    proxy_args: list[str] = []
    if args.tor:
        child_env["HTTP_PROXY"] = "socks5h://127.0.0.1:9050"
        child_env["HTTPS_PROXY"] = "socks5h://127.0.0.1:9050"
        proxy_args = ["-proxy", "socks5://127.0.0.1:9050"]

    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    runs_root = Path(TOOLS_ROOT + "/runs")
    run_dir = runs_root / stamp
    run_dir.mkdir(parents=True, exist_ok=True)

    target_lines = "\n".join(in_scope_targets) + "\n"
    stage_status = {}
    httpx_out = run_dir / "httpx.jsonl"
    nuclei_out = run_dir / "nuclei.jsonl"
    feed_out = run_dir / "ninja_feed.jsonl"

    # Stage 1: Recon
    httpx_res = run_cmd(
        ["httpx", "-silent", "-j", "-H", f"User-Agent: {stealth.get('user_agent', 'NinjaAudit/1.0')}", "-o", str(httpx_out)] + proxy_args,
        stdin_text=target_lines,
        check=False,
        env=child_env if args.tor else None,
    )
    stage_status["httpx"] = {"returncode": httpx_res.returncode,
                             "stderr": (httpx_res.stderr or "")[:200]}
    if httpx_out.exists() and httpx_out.stat().st_size > 0:
        run_cmd([
            "python3", TOOLS_ROOT + "/common/ninja_ingest.py",
            "--source", "httpx", "--input", str(httpx_out), "--out", str(feed_out),
        ])

    # Stage 2: Baseline Scan
    nuclei_input = str(httpx_out) if (httpx_out.exists() and httpx_out.stat().st_size > 0) else None
    auth_header_args = []
    if args.auth:
        import sys as _sys
        _sys.path.insert(0, TOOLS_ROOT + "/common")
        from ninja_auth import load_auth, nuclei_header_args
        _auth = load_auth(args.auth)
        for _t in in_scope_targets:
            auth_header_args = nuclei_header_args(_t, _auth, set(h.lower() for h in allowed))
            if auth_header_args:
                break
    nuclei_cmd = [
        "nuclei", "-t", args.templates,
        "-severity", "info,low,medium,high,critical",
        "-c", "3", "-jsonl", "-o", str(nuclei_out),
    ] + proxy_args + auth_header_args
    if nuclei_input:
        nuclei_cmd.extend(["-l", nuclei_input])
        nuclei_res = run_cmd(nuclei_cmd, check=False)
    else:
        nuclei_res = run_cmd(nuclei_cmd, stdin_text=target_lines, check=False)
    stage_status["nuclei"] = {"returncode": nuclei_res.returncode,
                              "stderr": (nuclei_res.stderr or "")[:200]}

    if nuclei_out.exists() and nuclei_out.stat().st_size > 0:
        run_cmd([
            "python3", TOOLS_ROOT + "/common/ninja_ingest.py",
            "--source", "nuclei", "--input", str(nuclei_out), "--out", str(feed_out),
        ])

    # Stage 3: Absorption & Hygiene
    absorb_cmd = [
        "python3", TOOLS_ROOT + "/modules/ninja_absorb.py",
        "--run-dir", str(run_dir), "--scope", str(scope_path),
    ]
    if args.tor:
        absorb_cmd.append("--tor")
    if args.auth:
        absorb_cmd.extend(["--auth", args.auth])
    absorb_res = run_cmd(absorb_cmd)
    stage_status["absorb"] = {"returncode": absorb_res.returncode,
                              "stderr": (absorb_res.stderr or "")[:200]}

    # Stage 3.8: Deep pentest (recon + port scan + CVE lookup)
    if args.deep:
        deep_status = {}
        in_scope_hosts = []
        for t in in_scope_targets:
            host = urlparse(t if "://" in t else f"http://{t}").hostname or ""
            if host:
                in_scope_hosts.append(host)
        in_scope_hosts = sorted(set(in_scope_hosts))
        for host in in_scope_hosts:
            recon_out = run_dir / f"recon_{host}.json"
            scan_out = run_dir / f"scan_{host}.json"
            enum_out = run_dir / f"enum_{host}.json"
            recon_cmd = ["python3", TOOLS_ROOT + "/modules/pentest/recon.py", host, "--out", str(recon_out)]
            if args.tor:
                recon_cmd.append("--tor")
            r1 = run_cmd(recon_cmd, check=False)
            deep_status[f"recon:{host}"] = {"returncode": r1.returncode}
            # collect subdomains for http_subdomain_takeover_check
            try:
                if recon_out.exists():
                    _rd = json.loads(recon_out.read_text(encoding="utf-8"))
                    _subs = _rd.get("subdomains", []) or []
                    _sub_file = Path("/tmp/ninja_subdomains.json")
                    _existing = []
                    if _sub_file.exists():
                        try:
                            _existing = json.loads(_sub_file.read_text(encoding="utf-8"))
                        except Exception:
                            _existing = []
                    _merged = sorted(set(_existing + _subs))
                    _sub_file.write_text(json.dumps(_merged), encoding="utf-8")
            except Exception:
                pass
            r2 = run_cmd(["python3", TOOLS_ROOT + "/modules/pentest/scanner.py", host, "--ports", args.ports, "--out", str(scan_out)], check=False)
            deep_status[f"scanner:{host}"] = {"returncode": r2.returncode}
            if scan_out.exists():
                cve_cmd = ["python3", TOOLS_ROOT + "/modules/pentest/cve_lookup.py", str(scan_out), "--out", str(enum_out)]
                if args.tor:
                    cve_cmd.append("--tor")
                r3 = run_cmd(cve_cmd, check=False)
                deep_status[f"cve_lookup:{host}"] = {"returncode": r3.returncode}
            # ingest each pentest output into the feed
            for src_file in (recon_out, scan_out, enum_out):
                if src_file.exists():
                    run_cmd([
                        "python3", TOOLS_ROOT + "/common/ninja_ingest.py",
                        "--source", "pentest", "--input", str(src_file),
                        "--out", str(feed_out),
                    ], check=False)
        stage_status["deep"] = deep_status

    # Stage 3.5: Triage & Summary Report
    run_cmd([
        "python3", TOOLS_ROOT + "/common/ninja_report.py",
        "--run-dir", str(run_dir),
    ])

    # Stage 3.6: optional attack pass (37 modules)
    if args.attack:
        attack_cmd = [
            "python3", TOOLS_ROOT + "/attack/runner.py",
            "--targets", *in_scope_targets,
            "--scope", str(scope_path),
            "--module", "all",
            "--run-dir", str(run_dir),
        ]
        if (run_dir / "httpx.jsonl").exists():
            attack_cmd.extend(["--httpx", str(run_dir / "httpx.jsonl")])
        if args.auth:
            attack_cmd.extend(["--auth", args.auth])
        if args.tor:
            attack_cmd.append("--tor")
        attack_res = run_cmd(attack_cmd, check=False)
        stage_status["attack"] = {"returncode": attack_res.returncode,
                                  "stderr": (attack_res.stderr or "")[:200]}
        # re-run report so attack findings land in report.md/json/html
        run_cmd([
            "python3", TOOLS_ROOT + "/common/ninja_report.py",
            "--run-dir", str(run_dir),
        ], check=False)

    summary = {
        "status": "ok",
        "run_dir": str(run_dir),
        "feed": str(feed_out),
        "report_md": str(run_dir / "report.md"),
        "stages": stage_status,
    }

    # Stage 4: Optional Encrypted Archive
    if args.archive:
        archive_dir = Path(TOOLS_ROOT + "/archives")
        archive_dir.mkdir(parents=True, exist_ok=True)
        enc_path = archive_dir / f"{stamp}.tar.gz.enc"
        tar_proc = subprocess.Popen(
            ["tar", "-czf", "-", "-C", str(runs_root), stamp],
            stdout=subprocess.PIPE,
        )
        passphrase = os.environ.get('NINJA_PASS')
        if passphrase:
            import tempfile
            tar_bytes = tar_proc.stdout.read() if tar_proc.stdout else b''
            with tempfile.TemporaryDirectory() as td:
                pass_path = os.path.join(td, 'pass.txt')
                with open(pass_path, 'w', encoding='utf-8') as pf:
                    pf.write(passphrase + chr(10))
                enc_proc = subprocess.run(
                    ['openssl', 'enc', '-aes-256-cbc', '-pbkdf2', '-salt', '-pass', f'file:{pass_path}', '-out', str(enc_path)],
                    input=tar_bytes,
                    check=True,
                )
        else:
            enc_proc = subprocess.run(
                ['openssl', 'enc', '-aes-256-cbc', '-pbkdf2', '-salt', '-out', str(enc_path)],
                stdin=tar_proc.stdout,
                check=True,
            )
        if tar_proc.stdout:
            tar_proc.stdout.close()
        tar_proc.wait()
        if enc_proc.returncode == 0:
            digest = write_sha256(enc_path)
            summary["archive"] = str(enc_path)
            summary["sha256"] = digest


    if args.archive and args.prune_verified:
        prune_res = run_cmd([
            "python3", TOOLS_ROOT + "/common/ninja_prune.py",
            "--keep-latest", "1", "--apply",
        ])
        summary["pruned"] = json.loads(prune_res.stdout).get("pruned", [])

    print(json.dumps(summary))
    return 0


if __name__ == "__main__":
    sys.exit(main())
