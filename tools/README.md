# Ninja — scope-gated recon + attack pipeline

## Quick start

    # 1. Self-check (should print 5/5 checks passed)
    ninja verify

    # 2. Put your target in scope
    cat > /root/tools/config/scope.json <<'SCOPE'
    {
      "allowed_hosts": ["example.com"],
      "denied_hosts": [],
      "ports": [80, 443],
      "notes": "authorization reference"
    }
    SCOPE

    # 3. Recon only (httpx -> nuclei -> absorb -> report)
    ninja recon --targets https://example.com

    # 4. Recon + deep pentest (subdomains + port scan + CVE lookup)
    ninja recon --targets https://example.com --deep --ports 80,443

    # 5. Recon + deep + attack pass (37 modules) in one run
    ninja recon --targets https://example.com --deep --attack

    # 6. Attack only (against an existing run or a fresh feed)
    ninja attack --targets https://example.com --scope config/scope.json --module all \
        --run-dir runs/<stamp> --httpx runs/<stamp>/httpx.jsonl

    # 7. Single module
    ninja attack --targets https://example.com --module http_trace_enabled

    # 8. Authenticated pass (token or cookie)
    ninja attack --targets https://example.com --module all --bearer "<jwt>"
    ninja attack --targets https://example.com --module all --cookie "sid=..."
    # or via auth.json:
    ninja attack --targets https://example.com --module all --auth config/auth.json

    # 9. Proxy capture + HTML viewer + replay
    ninja proxy --listen 127.0.0.1:8080 --out /tmp/cap.jsonl
    ninja proxy --html /tmp/cap.jsonl        # -> /tmp/cap.html
    ninja proxy --replay /tmp/cap.jsonl      # re-sends captured requests

    # 10. Diff two runs (what changed after a hardening pass)
    ninja diff runs/<old> runs/<new>

    # 11. Real-vulnerable lab status / run
    ninja lab --status
    ninja lab                 # Apache 2.4.49 CVE-2021-41773 (REAL-VERIFIED)

## Tests

    ninja verify              # 62 attack + 27 ninja tests + smokes + Tor fetch -> 5/5

# Ninja — scope-gated recon + attack pipeline

Two layers under this tree:

- **Recon pipeline** (`ninja_scan.py`): scope gate → httpx → nuclei → absorb →
  deep pentest (recon / scanner / cve_lookup) → ingest → report → optional
  encrypted archive.
- **Attack framework** (`attack/`): module runner + non-destructive check
  modules that confirm or deny exploitability on in-scope targets.

Egress goes through `/root/egress` (SOCKS5 + Tor kill switch) when `--tor`.

## Recon

    python3 ninja_scan.py --targets https://example.com --scope config/scope.json
    python3 ninja_scan.py --targets https://example.com --tor --deep --ports 80,443
    python3 ninja_scan.py --targets https://example.com --auth config/auth.json --archive

Flags: `--tor`, `--auth`, `--deep`, `--ports`, `--archive`, `--prune-verified`,
`--templates`, `--scope`, `--targets`.

Stages write to `/root/tools/runs/<stamp>/`; summary JSON includes per-stage
returncodes.

## Attack framework

    python3 attack/runner.py --targets https://example.com --list
    python3 attack/runner.py --targets https://example.com --scope config/scope.json \
        --module http_trace_enabled
    python3 attack/runner.py --targets https://example.com --scope config/scope.json \
        --module all --run-dir runs/<stamp> --tor --auth config/auth.json

Flags: `--targets`, `--scope`, `--module <name|all>`, `--auth`, `--tor`,
`--feed`, `--run-dir` (append to a scan run's feed), `--httpx` (tech context for
`--module all` applicability), `--list`.

Confirmed findings land in the report ranked by severity (`CONFIRMED:`);
non-confirmed checks stay in the feed as audit trail and are filtered from
`report.md`.

## Auth

Copy `config/auth.json.example` to `config/auth.json`. Scope-gated: headers and
cookies are only attached for hosts in `allowed_hosts`.

## Tests

    python3 verify.py     # 4 checks: ninja tests, attack tests, local absorb smoke, Tor fetch

## Honest limits

- Attack modules are verified against local mock vulnerable/patched servers, not
  against real vulnerable software.
- `pentest/scanner.py` is raw TCP, direct — not Tor-routed.
- TTL in egress is `None` in proot (no raw-socket capability).
- `classify.py` flags CDN edges; does not unmask an origin.
- No self-persisting survival on failure — retry/rotate/circuit-break only.
- Modules are hand-written checks, not an exploit generator. Each new module is
  one specific check, verified against a mock.

## Lab status (real-vulnerable verification)

`ninja lab` runs the local real-vulnerable lab in proot:

- **Apache 2.4.49 — CVE-2021-41773: VERIFIED.** Built from source in
  `/opt/apache-2.4.49`, config with `Require all granted` on `/`, runs on
  `127.0.0.1:8080`. `ninja lab` starts it, runs `cve_verify_apache_traversal`,
  and prints `[PASS] ... against real Apache 2.4.49`.

- **nginx 1.13.3 — CVE-2017-7529: NOT REPRODUCED with our cache config.**
  Built from source in `/opt/nginx-1.13` (patch: `ngx_user.c` current_salt
  line removed for modern glibc, `--with-ld-opt="-lcrypt"`,
  `--with-cc-opt="-Wno-error"`). Running with `proxy_cache` + `proxy_force_ranges on`
  returns `416` for every range payload (single huge negative, multi-range,
  two-huge-negatives) — the 2017 range overflow needs a specific cache state
  and content length that this build doesn't hit. The module
  `cve_verify_nginx_range` correctly reports "not confirmed" against this
  target (it confirmed against the mock where the inverted Content-Range
  was present). **nginx range CVE stays mock-verified.**

- **Spring Boot Actuator — `cve_verify_spring_actuator`: mock-only.**
  A real Spring Boot lab needs Maven + JDK (~200MB of deps in proot); not
  built. Module is mock-verified.

- **nginx merge-slash — `cve_verify_nginx_merge_slash`: mock-only.**
  Misconfig lab (alias without trailing slash) not built; module is
  mock-verified.

So: **1 of 4 CVE modules real-vulnerable verified (Apache).** The other three
are mock-verified, and the README says so instead of claiming otherwise.


## KEV / EPSS fetch (offline snapshots)

    # CISA KEV JSON -> config/kev.json  (then convert keys to {"CVE-...":{"kev":true,"epss":null}})
    curl -sS https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json \
      -o /tmp/kev_raw.json

    # FIRST EPSS CSV -> config/epss.json
    curl -sS https://epss.cyentia.com/epss_scores-current.csv.gz -o /tmp/epss.csv.gz

    # Convert both into config/kev.json (kev+epss combined) with:
    python3 - <<'PY'
    import json, gzip, csv, re
    kev_raw = json.load(open("/tmp/kev_raw.json"))
    kev = {v["cveID"]: {"kev": True, "epss": None} for v in kev_raw.get("vulnerabilities", [])}
    with gzip.open("/tmp/epss.csv.gz", "rt") as f:
        for row in csv.DictReader(r for r in f if not r.startswith("#")):
            cid = row.get("cve","").upper()
            if cid:
                kev.setdefault(cid, {"kev": False, "epss": None})["epss"] = float(row["epss"])
    json.dump(kev, open("/root/tools/config/kev.json","w"), indent=0)
    print("wrote", len(kev), "entries")
    PY
