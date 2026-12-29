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
"""Config-driven business-logic flow runner.

Flow JSON shape:
{
  "name": "azaman_role_enforcement",
  "target": "https://azm-backend-9o0b.onrender.com",
  "scope": "target-216",
  "steps": [
    {"name": "admin_list", "method": "GET", "path": "/api/admin/businesses",
     "session": "admin", "expect": 200},
    {"name": "nonadmin_list", "method": "GET", "path": "/api/admin/businesses",
     "session": "nonadmin", "expect_not": 200}
  ]
}

Each step:
  name        - label
  method      - GET/POST/PUT/PATCH/DELETE (default GET)
  path        - URL path or full URL; may contain {var} from prior capture
  session     - session name from session_store (omit for unauthenticated)
  body        - dict/str sent as JSON (optional)
  expect      - int or list of ints — status must match
  expect_not  - int or list of ints — status must NOT match
  capture     - dict {var_name: "dotted.json.path"} — capture value for later steps
  evidence    - substring that should be present in the response body (optional)
  stop_on_fail- bool — stop the flow if this step fails expectation (default False)

Returns list of step results and writes them to the feed.
"""
import json
import time
import urllib.request
import urllib.error
from datetime import datetime, timezone
from pathlib import Path

import sys
sys.path.insert(0, TOOLS_ROOT + "/common")
from session_store import token as _token
from scope import host_in_scope as _host_in_scope


def _get_nested(obj, dotted: str):
    cur = obj
    for part in dotted.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def _substitute(s: str, variables: dict) -> str:
    out = s
    for k, v in variables.items():
        out = out.replace("{" + k + "}", str(v))
    return out


def _send(method, url, body, headers, timeout=15.0):
    data = None
    h = {"User-Agent": "NinjaFlow/1.0", "Accept": "application/json"}
    if headers:
        h.update(headers)
    if body is not None:
        if isinstance(body, (dict, list)):
            data = json.dumps(body).encode()
            h.setdefault("Content-Type", "application/json")
        else:
            data = str(body).encode()
    req = urllib.request.Request(url, data=data, headers=h, method=method)
    t0 = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            b = r.read(262144).decode("utf-8", "ignore")
            return r.status, {k.lower(): v for k, v in r.headers.items()}, b, int((time.monotonic() - t0) * 1000)
    except urllib.error.HTTPError as e:
        try:
            b = e.read(262144).decode("utf-8", "ignore")
        except Exception:
            b = ""
        return e.code, {k.lower(): v for k, v in (e.headers or {}).items()}, b, int((time.monotonic() - t0) * 1000)
    except Exception as e:
        return 0, {}, f"error: {type(e).__name__}: {e}", int((time.monotonic() - t0) * 1000)


def run_flow(flow: dict, feed_path: Path | None = None) -> list:
    target = flow.get("target", "").rstrip("/")
    scope_path = flow.get("scope")
    scope = None
    if scope_path:
        p = Path(scope_path)
        if not p.exists() and "/" not in scope_path and not scope_path.endswith(".json"):
            alt = Path(TOOLS_ROOT + "/config/scopes") / f"{scope_path}.json"
            if alt.exists():
                p = alt
        if p.exists():
            scope = json.loads(p.read_text(encoding="utf-8"))

    variables = {}
    results = []
    stopped = False

    for step in flow.get("steps", []):
        if stopped:
            results.append({"name": step.get("name"), "skipped": True,
                            "reason": "previous step stopped the flow"})
            continue
        name = step.get("name", "step")
        method = step.get("method", "GET").upper()
        path = _substitute(step.get("path", "/"), variables)
        url = path if path.startswith("http") else target + path
        session_name = step.get("session")
        headers = {}
        if session_name:
            tok = _token(session_name)
            if not tok:
                results.append({
                    "name": name, "ok": False, "status": 0,
                    "error": f"session '{session_name}' not found — run `ninja login` first",
                })
                if step.get("stop_on_fail"):
                    stopped = True
                continue
            headers["Authorization"] = f"Bearer {tok}"
        if step.get("headers"):
            headers.update(step["headers"])

        # scope gate
        if scope:
            from urllib.parse import urlparse
            h = (urlparse(url).hostname or "").lower()
            if not _host_in_scope(h, scope):
                results.append({"name": name, "ok": False, "status": 0,
                                "error": f"host {h} not in scope"})
                continue

        status, resp_headers, body, ms = _send(method, url, step.get("body"), headers)
        expect = step.get("expect")
        expect_not = step.get("expect_not")
        ok = True
        reason = []
        if expect is not None:
            exp_list = expect if isinstance(expect, list) else [expect]
            if status not in exp_list:
                ok = False
                reason.append(f"expected {exp_list}, got {status}")
        if expect_not is not None:
            en_list = expect_not if isinstance(expect_not, list) else [expect_not]
            if status in en_list:
                ok = False
                reason.append(f"forbidden status {status} (expected NOT in {en_list})")
        if step.get("evidence"):
            if step["evidence"].lower() not in body.lower():
                ok = False
                reason.append(f"evidence '{step['evidence']}' not in body")

        # capture
        if step.get("capture") and status and status < 400:
            try:
                resp_json = json.loads(body) if body else {}
                for var_name, dotted in step["capture"].items():
                    v = _get_nested(resp_json, dotted)
                    if v is not None:
                        variables[var_name] = v
            except json.JSONDecodeError:
                pass

        evidence = body[:200].replace("\n", " ")
        results.append({
            "name": name, "method": method, "url": url,
            "status": status, "expect": expect, "expect_not": expect_not,
            "ok": ok, "reason": "; ".join(reason) if reason else "",
            "evidence": evidence, "duration_ms": ms,
        })
        if not ok and step.get("stop_on_fail"):
            stopped = True

    # write feed
    if feed_path is not None:
        feed_path.parent.mkdir(parents=True, exist_ok=True)
        ts = datetime.now(timezone.utc).isoformat()
        with feed_path.open("a", encoding="utf-8") as f:
            for r in results:
                rec = {
                    "timestamp": ts, "tool": "flow",
                    "target": r.get("url", target),
                    "severity": "high" if (not r.get("ok") and not r.get("skipped")) else "info",
                    "finding": (
                        f"FLOW {'PASS' if r.get('ok') else 'FAIL'}: {r.get('name')} — "
                        f"{r.get('method','')} {r.get('url','')} -> {r.get('status',0)}"
                        + (f" ({r.get('reason')})" if r.get("reason") else "")
                    ),
                    "id": f"flow:{r.get('name','')}",
                    "confidence": "confirmed" if not r.get("skipped") else "informational",
                    "evidence": [r.get("evidence", "")] if r.get("evidence") else [],
                }
                f.write(json.dumps(rec) + "\n")

    return results
