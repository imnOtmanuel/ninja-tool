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
"""Generic login: POST to a configured endpoint, extract a token via a dotted
path from the JSON response, save as a named session."""
import json
import sys
import urllib.request
import urllib.error
from pathlib import Path

sys.path.insert(0, TOOLS_ROOT + "/common")
from session_store import save as _save


def _get_nested(obj, dotted: str):
    cur = obj
    for part in dotted.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def login(target: str, path: str, body: dict, token_field: str,
          extra_headers: dict | None = None, timeout: float = 15.0) -> dict:
    """POST body to target+path, extract token from JSON response at token_field.
    Returns {'ok': True, 'token': ..., 'status': ..., 'expires_in': ...} or
    {'ok': False, 'error': ..., 'status': ..., 'body': ...}."""
    url = target.rstrip("/") + path
    headers = {"Content-Type": "application/json", "User-Agent": "NinjaLogin/1.0"}
    if extra_headers:
        headers.update(extra_headers)
    data = json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            resp_body = r.read(262144).decode("utf-8", "ignore")
            try:
                resp_json = json.loads(resp_body) if resp_body else {}
            except json.JSONDecodeError:
                return {"ok": False, "error": "response is not JSON",
                        "status": r.status, "body": resp_body[:500]}
            tok = _get_nested(resp_json, token_field)
            if not tok:
                return {"ok": False,
                        "error": f"token field '{token_field}' not found in response",
                        "status": r.status, "body": resp_body[:500],
                        "hint": "check the response shape and set token_field accordingly"}
            exp = resp_json.get("expiresIn") or resp_json.get("expires_in")
            return {"ok": True, "token": tok, "status": r.status,
                    "expires_in": exp, "body_preview": resp_body[:200]}
    except urllib.error.HTTPError as e:
        body_txt = ""
        try:
            body_txt = e.read(262144).decode("utf-8", "ignore")
        except Exception:
            pass
        return {"ok": False, "error": f"HTTP {e.code}", "status": e.code,
                "body": body_txt[:500]}
    except Exception as e:
        return {"ok": False, "error": f"{type(e).__name__}: {e}"}


def login_and_store(name: str, target: str, path: str, body: dict,
                    token_field: str, extra_headers: dict | None = None) -> dict:
    """Run login; if ok, save the token under name."""
    res = login(target, path, body, token_field, extra_headers=extra_headers)
    if res.get("ok"):
        _save(name, res["token"], target=target, expires_in=res.get("expires_in"))
        print(f"[*] logged in as '{name}' -> {target}{path} (status {res['status']})")
    else:
        print(f"[!] login '{name}' failed: {res.get('error')}")
        if res.get("body"):
            print(f"    response: {res['body'][:200]}")
        if res.get("hint"):
            print(f"    hint: {res['hint']}")
    return res
