# Ninja — scope-gated recon & security-assessment CLI

This bundle contains two trees:
  - `tools/`  — the Ninja CLI (recon pipeline, 46 attack modules, intelligence layer, labs, bridges)
  - `egress/` — the SOCKS5/Tor fail-closed egress layer (used when `--tor` is set or an egress config exists)

All scripts auto-detect their root. Optional overrides: `NINJA_ROOT` (tools tree),
`NINJA_EGRESS` (egress tree).

## Requirements

- Python 3.11+ (stdlib only for the core)
- Optional: `requests` (hook.py), `nuclei`, `httpx`, `nmap` (bridge), `tor` (egress),
  `dnsutils` (dig fallback; DoH is primary), JDK 17 + Maven (Spring lab).

## First run

    cd tools
    cp config/scope.json.example config/scope.json        # then edit allowed_hosts + notes
    cp ../egress/egress.toml.example ../egress/egress.toml
    # either run Tor on 127.0.0.1:9050, or set allow_direct = true in egress.toml
    python3 verify.py                                     # expect 5/5

`python3 ninja.py --help` shows all subcommands.

## Quick usage

    python3 ninja.py recon --targets https://example.com --deep --attack
    python3 ninja.py attack --targets https://example.com --scope example --module all
    python3 ninja.py flow login login.json --name admin
    python3 ninja.py flow run flow.json
    python3 ninja.py bundle https://example.com
    python3 ninja.py path runs/<stamp>
    python3 ninja.py lab --status
    python3 ninja.py diff runs/<old> runs/<new>

Scope is enforced: anything outside `allowed_hosts` is refused. Modules are
non-destructive by design — they confirm or deny with minimal probes.
The `flow` runner is the only place where you can drive multi-step
authenticated logic — flows are config JSONs you write per target.

## Safety

- Only test hosts you are authorized to test. Put the authorization reference
  in `config/scope.json`'s `notes`.
- Do not commit `config/scope.json`, `config/scopes/*.json`, `data/`, `runs/`,
  `reports/`, `logs/`, `feed.jsonl`, `sessions.json`.

## License / contributions

MIT — see LICENSE. How to add a module: see CONTRIBUTING.md.
