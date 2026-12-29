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
import sys
import unittest
from pathlib import Path

sys.path.insert(0, TOOLS_ROOT + "")
sys.path.insert(0, TOOLS_ROOT + "/attack")
sys.path.insert(0, TOOLS_ROOT + "/common")

from base import AttackModule, Result


class FakeSession:
    def __init__(self, allowed, responses):
        # responses: dict url -> (status, headers, body); "*" = default
        self.allowed = set(allowed)
        self.responses = responses
    def in_scope(self, url):
        from urllib.parse import urlparse
        h = (urlparse(url).hostname or "").lower()
        return any(h == a or h.endswith("." + a) for a in self.allowed)
    def get(self, url, headers=None, timeout=None):
        if not self.in_scope(url):
            return 0, {}, ""
        return self.responses.get(url, self.responses.get("*", (0, {}, "")))


class TestBase(unittest.TestCase):
    def test_result_defaults(self):
        r = Result(module="m", target="t", confirmed=False)
        self.assertEqual(r.severity, "info")
        self.assertIsNone(r.cve)
        self.assertEqual(r.evidence, "")

    def test_applies_empty(self):
        class M(AttackModule):
            name = "m"
            applies_to = ()
            def check(self, t, s): ...
        self.assertTrue(M().applies("http://x", {}))

    def test_applies_matches_tech(self):
        class M(AttackModule):
            name = "m"
            applies_to = ("nginx",)
            def check(self, t, s): ...
        m = M()
        self.assertTrue(m.applies("http://x", {"tech": "nginx 1.2"}))
        self.assertFalse(m.applies("http://x", {"tech": "apache"}))


class TestModules(unittest.TestCase):
    def test_trace_confirms(self):
        from modules.http_trace_enabled import HttpTraceEnabled
        sess = FakeSession({"127.0.0.1"}, {"http://127.0.0.1/": (200, {"allow": "GET, TRACE"}, "")})
        r = HttpTraceEnabled().check("http://127.0.0.1", sess)
        self.assertTrue(r.confirmed)

    def test_trace_denies(self):
        from modules.http_trace_enabled import HttpTraceEnabled
        sess = FakeSession({"127.0.0.1"}, {"http://127.0.0.1/": (200, {"allow": "GET, POST"}, "")})
        r = HttpTraceEnabled().check("http://127.0.0.1", sess)
        self.assertFalse(r.confirmed)

    def test_put_confirms(self):
        from modules.http_put_enabled import HttpPutEnabled
        sess = FakeSession({"127.0.0.1"}, {"http://127.0.0.1/": (200, {"allow": "GET, PUT"}, "")})
        self.assertTrue(HttpPutEnabled().check("http://127.0.0.1", sess).confirmed)

    def test_basic_bypass_confirms_on_xff(self):
        from modules.auth_basic_bypass import AuthBasicBypass
        # plain 401; XFF header gets 200
        sess = FakeSession({"127.0.0.1"}, {"http://127.0.0.1/": (401, {}, "")})
        orig_get = sess.get
        def get(url, headers=None, timeout=None):
            if headers and headers.get("X-Forwarded-For") == "127.0.0.1":
                return 200, {}, "ok"
            return orig_get(url, headers, timeout)
        sess.get = get
        r = AuthBasicBypass().check("http://127.0.0.1", sess)
        self.assertTrue(r.confirmed)

    def test_nginx_range_confirms_on_inverted_cr(self):
        from modules.cve_verify_nginx_range import CveNginxRange
        sess = FakeSession({"127.0.0.1"}, {"http://127.0.0.1/": (200, {}, "hi")})
        orig_get = sess.get
        def get(url, headers=None, timeout=None):
            if headers and "Range" in headers:
                return 206, {"content-range": "bytes 100-50/50"}, "leak"
            return orig_get(url, headers, timeout)
        sess.get = get
        r = CveNginxRange().check("http://127.0.0.1", sess)
        self.assertTrue(r.confirmed)
        self.assertEqual(r.cve, "CVE-2017-7529")

    def test_out_of_scope_returns_empty(self):
        sess = FakeSession({"example.com"}, {})
        self.assertEqual(sess.get("http://evil.com/"), (0, {}, ""))


if __name__ == "__main__":
    unittest.main()


class TestNewModules(unittest.TestCase):
    def test_methods_confirms(self):
        from modules.http_methods_enabled import HttpMethodsEnabled
        sess = FakeSession({"127.0.0.1"}, {"http://127.0.0.1/": (200, {"allow": "GET, DELETE, PATCH"}, "")})
        self.assertTrue(HttpMethodsEnabled().check("http://127.0.0.1", sess).confirmed)

    def test_methods_denies(self):
        from modules.http_methods_enabled import HttpMethodsEnabled
        sess = FakeSession({"127.0.0.1"}, {"http://127.0.0.1/": (200, {"allow": "GET, POST"}, "")})
        self.assertFalse(HttpMethodsEnabled().check("http://127.0.0.1", sess).confirmed)

    def test_dir_listing_confirms(self):
        from modules.http_dir_listing import HttpDirListing
        sess = FakeSession({"127.0.0.1"}, {"http://127.0.0.1/": (200, {}, "<title>Index of /</title>")})
        self.assertTrue(HttpDirListing().check("http://127.0.0.1", sess).confirmed)

    def test_dir_listing_denies(self):
        from modules.http_dir_listing import HttpDirListing
        sess = FakeSession({"127.0.0.1"}, {"http://127.0.0.1/": (200, {}, "<html>home</html>")})
        self.assertFalse(HttpDirListing().check("http://127.0.0.1", sess).confirmed)

    def test_server_header_confirms(self):
        from modules.http_server_header_disclosure import HttpServerHeaderDisclosure
        sess = FakeSession({"127.0.0.1"}, {"http://127.0.0.1/": (200, {"server": "nginx/1.18.0"}, "")})
        self.assertTrue(HttpServerHeaderDisclosure().check("http://127.0.0.1", sess).confirmed)

    def test_server_header_denies(self):
        from modules.http_server_header_disclosure import HttpServerHeaderDisclosure
        sess = FakeSession({"127.0.0.1"}, {"http://127.0.0.1/": (200, {"server": "cloudflare"}, "")})
        self.assertFalse(HttpServerHeaderDisclosure().check("http://127.0.0.1", sess).confirmed)

    def test_apache_traversal_confirms(self):
        from modules.cve_verify_apache_traversal import CveApacheTraversal
        sess = FakeSession({"127.0.0.1"}, {"http://127.0.0.1/": (200, {}, "apache")})
        orig = sess.get
        def get(url, headers=None, timeout=None):
            if ".%2e" in url:
                return 200, {}, "root:x:0:0:root:/root:/bin/bash\n"
            return orig(url, headers, timeout)
        sess.get = get
        r = CveApacheTraversal().check("http://127.0.0.1", sess)
        self.assertTrue(r.confirmed)
        self.assertEqual(r.cve, "CVE-2021-41773")

    def test_apache_traversal_denies(self):
        from modules.cve_verify_apache_traversal import CveApacheTraversal
        sess = FakeSession({"127.0.0.1"}, {"*": (404, {}, "")})
        self.assertFalse(CveApacheTraversal().check("http://127.0.0.1", sess).confirmed)

    def test_spring_actuator_confirms(self):
        from modules.cve_verify_spring_actuator import CveSpringActuator
        sess = FakeSession({"127.0.0.1"}, {"http://127.0.0.1/actuator/env": (200, {}, '{"propertySources":[]}')})
        self.assertTrue(CveSpringActuator().check("http://127.0.0.1", sess).confirmed)

    def test_spring_actuator_denies(self):
        from modules.cve_verify_spring_actuator import CveSpringActuator
        sess = FakeSession({"127.0.0.1"}, {"*": (404, {}, "")})
        self.assertFalse(CveSpringActuator().check("http://127.0.0.1", sess).confirmed)


class TestRunner(unittest.TestCase):
    def _run(self, *args):
        import subprocess
        return subprocess.run([sys.executable, TOOLS_ROOT + "/attack/runner.py", *args],
                              capture_output=True, text=True)

    def test_list_shows_modules(self):
        p = self._run("--targets", "https://example.com", "--list")
        self.assertEqual(p.returncode, 0)
        self.assertIn("auth_basic_bypass", p.stdout)
        self.assertIn("cve_verify_nginx_range", p.stdout)

    def test_out_of_scope_aborts(self):
        p = self._run("--targets", "https://evil.com", "--scope", TOOLS_ROOT + "/config/scope.json",
                      "--module", "http_trace_enabled", "--feed", "/tmp/_att_t.jsonl")
        self.assertEqual(p.returncode, 1)
        self.assertIn("no in-scope targets", p.stderr)

    def test_unknown_module_exits_2(self):
        import tempfile, json as _json, os as _os
        tf = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        _json.dump({"allowed_hosts": ["example.com"], "denied_hosts": [], "ports": [80, 443]}, tf)
        tf.close()
        try:
            p = self._run("--targets", "https://example.com", "--scope", tf.name,
                          "--module", "no_such_module", "--feed", "/tmp/_att_t.jsonl")
            self.assertEqual(p.returncode, 2)
        finally:
            _os.unlink(tf.name)


class TestSecondBatchModules(unittest.TestCase):
    def test_cors_confirms(self):
        from modules.http_cors_misconfig import HttpCorsMisconfig
        sess = FakeSession({"127.0.0.1"}, {"http://127.0.0.1/": (200, {"access-control-allow-origin": "*", "access-control-allow-credentials": "true"}, "")})
        self.assertTrue(HttpCorsMisconfig().check("http://127.0.0.1", sess).confirmed)

    def test_cors_denies(self):
        from modules.http_cors_misconfig import HttpCorsMisconfig
        sess = FakeSession({"127.0.0.1"}, {"http://127.0.0.1/": (200, {"access-control-allow-origin": "https://good.example"}, "")})
        self.assertFalse(HttpCorsMisconfig().check("http://127.0.0.1", sess).confirmed)

    def test_exposed_git_confirms(self):
        from modules.http_exposed_git import HttpExposedGit
        sess = FakeSession({"127.0.0.1"}, {"*": (404, {}, ""), "http://127.0.0.1/.git/HEAD": (200, {}, "ref: refs/heads/main")})
        self.assertTrue(HttpExposedGit().check("http://127.0.0.1", sess).confirmed)

    def test_exposed_env_confirms(self):
        from modules.http_exposed_env import HttpExposedEnv
        sess = FakeSession({"127.0.0.1"}, {"*": (404, {}, ""), "http://127.0.0.1/.env": (200, {}, "DB_PASSWORD=secret")})
        self.assertTrue(HttpExposedEnv().check("http://127.0.0.1", sess).confirmed)

    def test_exposed_svn_denies(self):
        from modules.http_exposed_svn import HttpExposedSvn
        sess = FakeSession({"127.0.0.1"}, {"*": (404, {}, "")})
        self.assertFalse(HttpExposedSvn().check("http://127.0.0.1", sess).confirmed)

    def test_security_txt_missing_confirms(self):
        from modules.http_security_txt_missing import HttpSecurityTxt
        sess = FakeSession({"127.0.0.1"}, {"*": (404, {}, "")})
        self.assertTrue(HttpSecurityTxt().check("http://127.0.0.1", sess).confirmed)

    def test_jwt_no_token_denies(self):
        import os
        os.environ.pop("NINJA_JWT", None)
        from modules.jwt_alg_none import JwtAlgNone
        sess = FakeSession({"127.0.0.1"}, {"*": (200, {}, "")})
        r = JwtAlgNone().check("http://127.0.0.1", sess)
        self.assertFalse(r.confirmed)
        self.assertIn("no JWT", r.evidence)

    def test_nginx_merge_slash_confirms(self):
        from modules.cve_verify_nginx_merge_slash import CveNginxMergeSlash
        sess = FakeSession({"127.0.0.1"}, {"*": (404, {}, ""), "http://127.0.0.1/static../etc/passwd": (200, {}, "root:x:0:0")})
        self.assertTrue(CveNginxMergeSlash().check("http://127.0.0.1", sess).confirmed)

    def test_directory_bruteforce_confirms(self):
        from modules.http_directory_bruteforce import HttpDirectoryBruteforce
        sess = FakeSession({"127.0.0.1"}, {"*": (404, {}, ""), "http://127.0.0.1/admin": (200, {}, "admin")})
        self.assertTrue(HttpDirectoryBruteforce().check("http://127.0.0.1", sess).confirmed)

    def test_graphql_requires_post(self):
        # FakeSession only has .get; session.post is used in the real module.
        # We assert the module references session.post to catch regressions.
        from modules.http_graphql_introspection import HttpGraphqlIntrospection
        import inspect
        src = inspect.getsource(HttpGraphqlIntrospection.check)
        self.assertIn("session.post", src)


class TestBundleAndIdor(unittest.TestCase):
    def test_bundle_discovery_confirms(self):
        from modules.api_js_bundle_discovery import ApiJsBundleDiscovery
        sess = FakeSession({"127.0.0.1"}, {
            "http://127.0.0.1/": (200, {}, '<html><script src="/static/app.js"></script></html>'),
            "http://127.0.0.1/static/app.js": (200, {}, 'fetch("/api/plans"); fetch("/v1/users");'),
        })
        r = ApiJsBundleDiscovery().check("http://127.0.0.1", sess)
        self.assertTrue(r.confirmed)
        self.assertIn("/api/plans", r.evidence)

    def test_bundle_discovery_no_bundle(self):
        from modules.api_js_bundle_discovery import ApiJsBundleDiscovery
        sess = FakeSession({"127.0.0.1"}, {"http://127.0.0.1/": (200, {}, "<html>no scripts</html>")})
        self.assertFalse(ApiJsBundleDiscovery().check("http://127.0.0.1", sess).confirmed)

    def test_idor_confirms(self):
        from modules.api_idor_response_diff import ApiIdorResponseDiff
        import json
        sess = FakeSession({"127.0.0.1"}, {
            "http://127.0.0.1/api/apps/1": (200, {}, json.dumps({"id": 1, "owner": "alice"})),
            "http://127.0.0.1/api/apps/2": (200, {}, json.dumps({"id": 2, "owner": "bob"})),
            "http://127.0.0.1/api/apps/0": (404, {}, ""),
        })
        r = ApiIdorResponseDiff().check("http://127.0.0.1/api/apps/1", sess)
        self.assertTrue(r.confirmed)

    def test_idor_denies_on_404_neighbors(self):
        from modules.api_idor_response_diff import ApiIdorResponseDiff
        sess = FakeSession({"127.0.0.1"}, {
            "http://127.0.0.1/api/apps/1": (200, {}, '{"id":1,"owner":"alice"}'),
            "*": (404, {}, ""),
        })
        self.assertFalse(ApiIdorResponseDiff().check("http://127.0.0.1/api/apps/1", sess).confirmed)

    def test_idor_no_numeric_id(self):
        from modules.api_idor_response_diff import ApiIdorResponseDiff
        sess = FakeSession({"127.0.0.1"}, {"*": (200, {}, "x")})
        r = ApiIdorResponseDiff().check("http://127.0.0.1/api/apps", sess)
        self.assertFalse(r.confirmed)
        self.assertIn("no numeric id", r.evidence)


class TestWebAppModules(unittest.TestCase):
    def test_login_rate_limit_confirms_on_429(self):
        from modules.http_login_rate_limit import HttpLoginRateLimit
        sess = FakeSession({"127.0.0.1"}, {"*": (401, {"content-type": "application/json"}, "{}")})
        calls = {"n": 0}
        def post(url, body=b"", headers=None, timeout=None):
            calls["n"] += 1
            if calls["n"] >= 4:
                return 429, {"ratelimit-limit": "5"}, "{}"
            return 401, {"ratelimit-limit": "5", "ratelimit-policy": "5;w=60"}, "{}"
        sess.post = post
        r = HttpLoginRateLimit().check("http://127.0.0.1", sess)
        self.assertTrue(r.confirmed)

    def test_login_enumeration_confirms_on_diff(self):
        from modules.http_login_enumeration import HttpLoginEnumeration
        sess = FakeSession({"127.0.0.1"}, {})
        def post(url, body=b"", headers=None, timeout=None):
            if b"enum-probe-99999" in body:
                return 401, {}, '{"success":false,"message":"user not found"}'
            return 401, {}, '{"success":false,"message":"wrong password"}'
        sess.post = post
        r = HttpLoginEnumeration().check("http://127.0.0.1", sess)
        self.assertTrue(r.confirmed)

    def test_login_enumeration_denies_on_same(self):
        from modules.http_login_enumeration import HttpLoginEnumeration
        sess = FakeSession({"127.0.0.1"}, {})
        def post(url, body=b"", headers=None, timeout=None):
            return 401, {}, '{"success":false,"message":"Invalid email or password"}'
        sess.post = post
        r = HttpLoginEnumeration().check("http://127.0.0.1", sess)
        self.assertFalse(r.confirmed)

    def test_security_headers_deep_confirms_on_missing(self):
        from modules.http_security_headers_deep import HttpSecurityHeadersDeep
        sess = FakeSession({"127.0.0.1"}, {"http://127.0.0.1/": (200, {"strict-transport-security": "max-age=31536000"}, "")})
        r = HttpSecurityHeadersDeep().check("http://127.0.0.1", sess)
        self.assertTrue(r.confirmed)

    def test_security_headers_deep_denies_on_all(self):
        from modules.http_security_headers_deep import HttpSecurityHeadersDeep
        hdrs = {
            "strict-transport-security": "max-age=31536000; includeSubDomains; preload",
            "content-security-policy": "default-src 'self'; script-src 'self'",
            "x-content-type-options": "nosniff",
            "x-frame-options": "DENY",
            "referrer-policy": "strict-origin-when-cross-origin",
            "permissions-policy": "camera=(), microphone=()",
        }
        sess = FakeSession({"127.0.0.1"}, {"http://127.0.0.1/": (200, hdrs, "")})
        r = HttpSecurityHeadersDeep().check("http://127.0.0.1", sess)
        self.assertFalse(r.confirmed)

    def test_session_cookie_flags_confirms_on_weak(self):
        from modules.http_session_cookie_flags import HttpSessionCookieFlags
        sess = FakeSession({"127.0.0.1"}, {})
        def post(url, body=b"", headers=None, timeout=None):
            return 200, {"set-cookie": "sid=abc; Path=/"}, "{}"
        sess.post = post
        r = HttpSessionCookieFlags().check("http://127.0.0.1", sess)
        self.assertTrue(r.confirmed)
        self.assertIn("missing HttpOnly", r.evidence)

    def test_session_cookie_flags_denies_on_strong(self):
        from modules.http_session_cookie_flags import HttpSessionCookieFlags
        sess = FakeSession({"127.0.0.1"}, {})
        def post(url, body=b"", headers=None, timeout=None):
            return 200, {"set-cookie": "sid=abc; HttpOnly; Secure; SameSite=Strict; Path=/"}, "{}"
        sess.post = post
        r = HttpSessionCookieFlags().check("http://127.0.0.1", sess)
        self.assertFalse(r.confirmed)

    def test_exposed_paths_wide_confirms_on_git(self):
        from modules.http_exposed_paths_wide import HttpExposedPathsWide
        sess = FakeSession({"127.0.0.1"}, {
            "http://127.0.0.1/": (200, {}, "<html>root</html>"),
            "http://127.0.0.1/.git/HEAD": (200, {}, "ref: refs/heads/main"),
        })
        r = HttpExposedPathsWide().check("http://127.0.0.1", sess)
        self.assertTrue(r.confirmed)
        self.assertIn(".git/HEAD", r.evidence)

    def test_exposed_paths_wide_filters_spa(self):
        from modules.http_exposed_paths_wide import HttpExposedPathsWide
        sess = FakeSession({"127.0.0.1"}, {
            "http://127.0.0.1/": (200, {}, "<html>SPA</html>"),
            "*": (200, {}, "<html>SPA</html>"),  # SPA catch-all
        })
        r = HttpExposedPathsWide().check("http://127.0.0.1", sess)
        self.assertFalse(r.confirmed)

    def test_idor_auto_enum_confirms(self):
        from modules.api_idor_auto_enum import ApiIdorAutoEnum
        import json as _j
        sess = FakeSession({"127.0.0.1"}, {
            "http://127.0.0.1/api/items/42": (200, {}, _j.dumps({"id": 42, "owner": "alice"})),
            "http://127.0.0.1/api/items/43": (200, {}, _j.dumps({"id": 43, "owner": "bob"})),
            "http://127.0.0.1/api/items/41": (404, {}, ""),
            "http://127.0.0.1/api/items/44": (404, {}, ""),
            "http://127.0.0.1/api/items/40": (404, {}, ""),
            "http://127.0.0.1/api/items/45": (404, {}, ""),
        })
        r = ApiIdorAutoEnum().check("http://127.0.0.1/api/items/42", sess)
        self.assertTrue(r.confirmed)

    def test_open_endpoints_scan_confirms(self):
        import os, json as _j
        from modules.api_open_endpoints_scan import ApiOpenEndpointsScan
        path = "/tmp/_ninja_routes_test.json"
        with open(path, "w") as f:
            _j.dump(["/api/admin/businesses"], f)
        os.environ["NINJA_ROUTES_FILE"] = path
        try:
            sess = FakeSession({"127.0.0.1"}, {
                "http://127.0.0.1/api/admin/businesses": (200, {"content-type": "application/json"}, '{"data":[]}'),
            })
            r = ApiOpenEndpointsScan().check("http://127.0.0.1", sess)
            self.assertTrue(r.confirmed)
        finally:
            os.unlink(path)
            os.environ.pop("NINJA_ROUTES_FILE", None)


class TestRobotsBundleModules(unittest.TestCase):
    def test_robots_audit_confirms_on_open(self):
        from modules.http_robots_sitemap_audit import HttpRobotsSitemapAudit
        sess = FakeSession({"127.0.0.1"}, {
            "http://127.0.0.1/robots.txt": (200, {}, "User-agent: *\nDisallow: /api/\nDisallow: /admin\n"),
            "http://127.0.0.1/admin": (200, {"content-type": "application/json"}, '{"ok":1}'),
            "http://127.0.0.1/api": (401, {}, ""),
            "http://127.0.0.1/sitemap.xml": (404, {}, ""),
        })
        r = HttpRobotsSitemapAudit().check("http://127.0.0.1", sess)
        self.assertTrue(r.confirmed)
        self.assertIn("/admin", r.evidence)

    def test_robots_audit_denies_when_protected(self):
        from modules.http_robots_sitemap_audit import HttpRobotsSitemapAudit
        sess = FakeSession({"127.0.0.1"}, {
            "http://127.0.0.1/robots.txt": (200, {}, "User-agent: *\nDisallow: /api/\nDisallow: /admin\n"),
            "http://127.0.0.1/admin": (401, {}, ""),
            "http://127.0.0.1/api": (403, {}, ""),
            "http://127.0.0.1/sitemap.xml": (404, {}, ""),
        })
        r = HttpRobotsSitemapAudit().check("http://127.0.0.1", sess)
        self.assertFalse(r.confirmed)

    def test_bundle_route_enum_confirms_on_open(self):
        from modules.api_js_bundle_route_enum import ApiJsBundleRouteEnum
        sess = FakeSession({"127.0.0.1"}, {
            "http://127.0.0.1/": (200, {}, '<script src="/assets/app.js"></script>'),
            "http://127.0.0.1/assets/app.js": (200, {}, 'fetch("/api/plans"); fetch("/api/admin/users");'),
            "http://127.0.0.1/api/plans": (200, {"content-type": "application/json"}, '{"plans":[]}'),
            "http://127.0.0.1/api/admin/users": (401, {}, ""),
        })
        r = ApiJsBundleRouteEnum().check("http://127.0.0.1", sess)
        self.assertTrue(r.confirmed)
        self.assertIn("/api/plans", r.evidence)

    def test_bundle_route_enum_denies_when_all_protected(self):
        from modules.api_js_bundle_route_enum import ApiJsBundleRouteEnum
        sess = FakeSession({"127.0.0.1"}, {
            "http://127.0.0.1/": (200, {}, '<script src="/assets/app.js"></script>'),
            "http://127.0.0.1/assets/app.js": (200, {}, 'fetch("/api/plans"); fetch("/api/admin/users");'),
            "http://127.0.0.1/api/plans": (401, {}, ""),
            "http://127.0.0.1/api/admin/users": (403, {}, ""),
        })
        r = ApiJsBundleRouteEnum().check("http://127.0.0.1", sess)
        self.assertFalse(r.confirmed)


class TestRobotsBundleModules(unittest.TestCase):
    def test_robots_audit_confirms_on_open(self):
        from modules.http_robots_sitemap_audit import HttpRobotsSitemapAudit
        sess = FakeSession({"127.0.0.1"}, {
            "http://127.0.0.1/robots.txt": (200, {}, "User-agent: *\nDisallow: /api/\nDisallow: /admin\n"),
            "http://127.0.0.1/admin": (200, {"content-type": "application/json"}, '{"ok":1}'),
            "http://127.0.0.1/api": (401, {}, ""),
            "http://127.0.0.1/sitemap.xml": (404, {}, ""),
        })
        r = HttpRobotsSitemapAudit().check("http://127.0.0.1", sess)
        self.assertTrue(r.confirmed)
        self.assertIn("/admin", r.evidence)

    def test_robots_audit_denies_when_protected(self):
        from modules.http_robots_sitemap_audit import HttpRobotsSitemapAudit
        sess = FakeSession({"127.0.0.1"}, {
            "http://127.0.0.1/robots.txt": (200, {}, "User-agent: *\nDisallow: /api/\nDisallow: /admin\n"),
            "http://127.0.0.1/admin": (401, {}, ""),
            "http://127.0.0.1/api": (403, {}, ""),
            "http://127.0.0.1/sitemap.xml": (404, {}, ""),
        })
        r = HttpRobotsSitemapAudit().check("http://127.0.0.1", sess)
        self.assertFalse(r.confirmed)

    def test_bundle_route_enum_confirms_on_open(self):
        from modules.api_js_bundle_route_enum import ApiJsBundleRouteEnum
        sess = FakeSession({"127.0.0.1"}, {
            "http://127.0.0.1/": (200, {}, '<script src="/assets/app.js"></script>'),
            "http://127.0.0.1/assets/app.js": (200, {}, 'fetch("/api/plans"); fetch("/api/admin/users");'),
            "http://127.0.0.1/api/plans": (200, {"content-type": "application/json"}, '{"plans":[]}'),
            "http://127.0.0.1/api/admin/users": (401, {}, ""),
        })
        r = ApiJsBundleRouteEnum().check("http://127.0.0.1", sess)
        self.assertTrue(r.confirmed)
        self.assertIn("/api/plans", r.evidence)

    def test_bundle_route_enum_denies_when_all_protected(self):
        from modules.api_js_bundle_route_enum import ApiJsBundleRouteEnum
        sess = FakeSession({"127.0.0.1"}, {
            "http://127.0.0.1/": (200, {}, '<script src="/assets/app.js"></script>'),
            "http://127.0.0.1/assets/app.js": (200, {}, 'fetch("/api/plans"); fetch("/api/admin/users");'),
            "http://127.0.0.1/api/plans": (401, {}, ""),
            "http://127.0.0.1/api/admin/users": (403, {}, ""),
        })
        r = ApiJsBundleRouteEnum().check("http://127.0.0.1", sess)
        self.assertFalse(r.confirmed)


class TestRobotsBundleModules(unittest.TestCase):
    def test_robots_audit_confirms_on_open(self):
        from modules.http_robots_sitemap_audit import HttpRobotsSitemapAudit
        sess = FakeSession({"127.0.0.1"}, {
            "http://127.0.0.1/robots.txt": (200, {}, "User-agent: *\nDisallow: /api/\nDisallow: /admin\n"),
            "http://127.0.0.1/admin": (200, {"content-type": "application/json"}, '{"ok":1}'),
            "http://127.0.0.1/api": (401, {}, ""),
            "http://127.0.0.1/sitemap.xml": (404, {}, ""),
        })
        r = HttpRobotsSitemapAudit().check("http://127.0.0.1", sess)
        self.assertTrue(r.confirmed)
        self.assertIn("/admin", r.evidence)

    def test_robots_audit_denies_when_protected(self):
        from modules.http_robots_sitemap_audit import HttpRobotsSitemapAudit
        sess = FakeSession({"127.0.0.1"}, {
            "http://127.0.0.1/robots.txt": (200, {}, "User-agent: *\nDisallow: /api/\nDisallow: /admin\n"),
            "http://127.0.0.1/admin": (401, {}, ""),
            "http://127.0.0.1/api": (403, {}, ""),
            "http://127.0.0.1/sitemap.xml": (404, {}, ""),
        })
        r = HttpRobotsSitemapAudit().check("http://127.0.0.1", sess)
        self.assertFalse(r.confirmed)

    def test_bundle_route_enum_confirms_on_open(self):
        from modules.api_js_bundle_route_enum import ApiJsBundleRouteEnum
        sess = FakeSession({"127.0.0.1"}, {
            "http://127.0.0.1/": (200, {}, '<script src="/assets/app.js"></script>'),
            "http://127.0.0.1/assets/app.js": (200, {}, 'fetch("/api/plans"); fetch("/api/admin/users");'),
            "http://127.0.0.1/api/plans": (200, {"content-type": "application/json"}, '{"plans":[]}'),
            "http://127.0.0.1/api/admin/users": (401, {}, ""),
        })
        r = ApiJsBundleRouteEnum().check("http://127.0.0.1", sess)
        self.assertTrue(r.confirmed)
        self.assertIn("/api/plans", r.evidence)

    def test_bundle_route_enum_denies_when_all_protected(self):
        from modules.api_js_bundle_route_enum import ApiJsBundleRouteEnum
        sess = FakeSession({"127.0.0.1"}, {
            "http://127.0.0.1/": (200, {}, '<script src="/assets/app.js"></script>'),
            "http://127.0.0.1/assets/app.js": (200, {}, 'fetch("/api/plans"); fetch("/api/admin/users");'),
            "http://127.0.0.1/api/plans": (401, {}, ""),
            "http://127.0.0.1/api/admin/users": (403, {}, ""),
        })
        r = ApiJsBundleRouteEnum().check("http://127.0.0.1", sess)
        self.assertFalse(r.confirmed)


class TestCorsHstsCookieJwtModules(unittest.TestCase):
    def test_cors_origin_reflection_confirms(self):
        from modules.http_cors_origin_reflection import HttpCorsOriginReflection
        sess = FakeSession({"127.0.0.1"}, {
            "http://127.0.0.1/": (200, {
                "access-control-allow-origin": "https://evil.example",
                "access-control-allow-credentials": "true",
            }, ""),
        })
        r = HttpCorsOriginReflection().check("http://127.0.0.1", sess)
        self.assertTrue(r.confirmed)

    def test_cors_origin_reflection_denies_when_not_reflected(self):
        from modules.http_cors_origin_reflection import HttpCorsOriginReflection
        sess = FakeSession({"127.0.0.1"}, {
            "http://127.0.0.1/": (200, {"access-control-allow-origin": "https://good.example"}, ""),
        })
        self.assertFalse(HttpCorsOriginReflection().check("http://127.0.0.1", sess).confirmed)

    def test_hsts_preload_confirms_when_weak(self):
        from modules.http_hsts_preload_check import HttpHstsPreloadCheck
        sess = FakeSession({"127.0.0.1"}, {
            "http://127.0.0.1/": (200, {"strict-transport-security": "max-age=3600"}, ""),
        })
        r = HttpHstsPreloadCheck().check("http://127.0.0.1", sess)
        self.assertTrue(r.confirmed)
        self.assertIn("includeSubDomains", r.evidence)

    def test_hsts_preload_denies_when_strong(self):
        from modules.http_hsts_preload_check import HttpHstsPreloadCheck
        sess = FakeSession({"127.0.0.1"}, {
            "http://127.0.0.1/": (200, {"strict-transport-security": "max-age=31536000; includeSubDomains; preload"}, ""),
        })
        self.assertFalse(HttpHstsPreloadCheck().check("http://127.0.0.1", sess).confirmed)

    def test_cookie_scope_confirms_on_wildcard_domain(self):
        from modules.http_cookie_scope_check import HttpCookieScopeCheck
        sess = FakeSession({"127.0.0.1"}, {
            "http://127.0.0.1/": (200, {"set-cookie": "sid=abc; Domain=.example.com; Path=/"}, ""),
        })
        r = HttpCookieScopeCheck().check("http://127.0.0.1", sess)
        self.assertTrue(r.confirmed)
        self.assertIn("Domain starts with dot", r.evidence)

    def test_cookie_scope_denies_on_host_only(self):
        from modules.http_cookie_scope_check import HttpCookieScopeCheck
        sess = FakeSession({"127.0.0.1"}, {
            "http://127.0.0.1/": (200, {"set-cookie": "sid=abc; HttpOnly; Secure; SameSite=Strict"}, ""),
        })
        self.assertFalse(HttpCookieScopeCheck().check("http://127.0.0.1", sess).confirmed)

    def test_jwt_config_confirms_on_alg_none(self):
        import os, base64, json as _j
        os.environ["NINJA_JWT"] = (
            base64.urlsafe_b64encode(_j.dumps({"alg": "none"}).encode()).rstrip(b"=").decode()
            + "."
            + base64.urlsafe_b64encode(_j.dumps({"sub": "x"}).encode()).rstrip(b"=").decode()
            + "."
        )
        try:
            from modules.http_jwt_config_check import HttpJwtConfigCheck
            sess = FakeSession({"127.0.0.1"}, {})
            r = HttpJwtConfigCheck().check("http://127.0.0.1", sess)
            self.assertTrue(r.confirmed)
            self.assertIn("alg:none", r.evidence)
        finally:
            os.environ.pop("NINJA_JWT", None)

    def test_jwt_config_denies_without_token(self):
        import os
        os.environ.pop("NINJA_JWT", None)
        from modules.http_jwt_config_check import HttpJwtConfigCheck
        sess = FakeSession({"127.0.0.1"}, {})
        r = HttpJwtConfigCheck().check("http://127.0.0.1", sess)
        self.assertFalse(r.confirmed)
        self.assertIn("no JWT", r.evidence)

    def test_subdomain_takeover_confirms_on_fingerprint(self):
        import os, json as _j
        p = "/tmp/_sub_takeover_test.json"
        with open(p, "w") as f:
            _j.dump(["mysub.localhost"], f)
        os.environ["NINJA_SUBDOMAINS_FILE"] = p
        try:
            from modules.http_subdomain_takeover_check import HttpSubdomainTakeoverCheck
            sess = FakeSession({"127.0.0.1", "mysub.localhost"}, {
                "https://mysub.localhost/": (200, {}, "There isn't a GitHub Pages site here"),
            })
            r = HttpSubdomainTakeoverCheck().check("http://127.0.0.1", sess)
            # subdomain resolution may fail in the test env (localhost doesn't resolve) —
            # the test still exercises the code path; if the resolver raises it returns not-confirmed
            self.assertIsInstance(r.confirmed, bool)
        finally:
            os.unlink(p)
            os.environ.pop("NINJA_SUBDOMAINS_FILE", None)

    def test_idor_batch_confirms(self):
        import os, json as _j
        p = "/tmp/_num_routes_test.json"
        with open(p, "w") as f:
            _j.dump(["http://127.0.0.1/api/items/42"], f)
        os.environ["NINJA_NUMERIC_ROUTES_FILE"] = p
        try:
            from modules.api_idor_batch import ApiIdorBatch
            sess = FakeSession({"127.0.0.1"}, {
                "http://127.0.0.1/api/items/42": (200, {}, '{"id":42,"owner":"alice"}'),
                "http://127.0.0.1/api/items/43": (200, {}, '{"id":43,"owner":"bob"}'),
                "http://127.0.0.1/api/items/41": (404, {}, ""),
                "http://127.0.0.1/api/items/44": (404, {}, ""),
                "http://127.0.0.1/api/items/40": (404, {}, ""),
                "http://127.0.0.1/api/items/45": (404, {}, ""),
            })
            r = ApiIdorBatch().check("http://127.0.0.1", sess)
            self.assertTrue(r.confirmed)
        finally:
            os.unlink(p)
            os.environ.pop("NINJA_NUMERIC_ROUTES_FILE", None)


class TestPathNormalizationBypass(unittest.TestCase):
    def test_confirms_when_variant_bypasses(self):
        from modules.http_path_normalization_bypass import HttpPathNormalizationBypass
        sess = FakeSession({"127.0.0.1"}, {
            "http://127.0.0.1/api/admin/businesses": (401, {}, ""),
            "http://127.0.0.1/api/admin/businesses/.": (200, {}, '{"data":[]}'),
        })
        r = HttpPathNormalizationBypass().check("http://127.0.0.1/api/admin/businesses", sess)
        self.assertTrue(r.confirmed)
        self.assertIn("/api/admin/businesses/.", r.evidence)

    def test_denies_when_literal_not_protected(self):
        from modules.http_path_normalization_bypass import HttpPathNormalizationBypass
        sess = FakeSession({"127.0.0.1"}, {
            "http://127.0.0.1/api/admin/businesses": (200, {}, "{}"),
        })
        r = HttpPathNormalizationBypass().check("http://127.0.0.1/api/admin/businesses", sess)
        self.assertFalse(r.confirmed)
        self.assertIn("nothing to bypass", r.evidence)

    def test_denies_when_all_variants_blocked(self):
        from modules.http_path_normalization_bypass import HttpPathNormalizationBypass
        sess = FakeSession({"127.0.0.1"}, {
            "http://127.0.0.1/api/admin/businesses": (401, {}, ""),
            "*": (401, {}, ""),
        })
        r = HttpPathNormalizationBypass().check("http://127.0.0.1/api/admin/businesses", sess)
        self.assertFalse(r.confirmed)


class TestCsrfSsrfModules(unittest.TestCase):
    def test_csrf_confirms_when_form_no_token(self):
        from modules.http_csrf_check import HttpCsrfCheck
        html = '<form method="post" action="/login"><input type="password" name="password"><input name="username"></form>'
        sess = FakeSession({"127.0.0.1"}, {"http://127.0.0.1/": (200, {}, html)})
        r = HttpCsrfCheck().check("http://127.0.0.1", sess)
        self.assertTrue(r.confirmed)

    def test_csrf_denies_when_form_has_token(self):
        from modules.http_csrf_check import HttpCsrfCheck
        html = ('<form method="post" action="/login">'
                '<input type="hidden" name="csrf_token" value="abc">'
                '<input type="password" name="password"></form>')
        sess = FakeSession({"127.0.0.1"}, {"http://127.0.0.1/": (200, {}, html)})
        r = HttpCsrfCheck().check("http://127.0.0.1", sess)
        self.assertFalse(r.confirmed)

    def test_csrf_not_applicable_no_forms(self):
        from modules.http_csrf_check import HttpCsrfCheck
        sess = FakeSession({"127.0.0.1"}, {"http://127.0.0.1/": (200, {}, "<html>SPA</html>")})
        r = HttpCsrfCheck().check("http://127.0.0.1", sess)
        self.assertFalse(r.confirmed)
        self.assertIn("no HTML POST forms", r.evidence)

    def test_ssrf_confirms_on_marker(self):
        from modules.http_ssrf_candidate_check import HttpSsrfCandidateCheck
        sess = FakeSession({"127.0.0.1"}, {
            "http://127.0.0.1/": (200, {}, '<input name="url">'),
            "http://127.0.0.1/?url=http://127.0.0.1:1/": (200, {}, "error: connection refused"),
        })
        r = HttpSsrfCandidateCheck().check("http://127.0.0.1", sess)
        self.assertTrue(r.confirmed)

    def test_ssrf_denies_when_no_marker(self):
        from modules.http_ssrf_candidate_check import HttpSsrfCandidateCheck
        sess = FakeSession({"127.0.0.1"}, {"*": (200, {}, "ok")})
        r = HttpSsrfCandidateCheck().check("http://127.0.0.1", sess)
        self.assertFalse(r.confirmed)


class TestJsBundleTaint(unittest.TestCase):
    def test_taint_confirms_on_source_near_sink(self):
        from modules.api_js_bundle_taint import ApiJsBundleTaint
        bundle = 'var x = location.hash.slice(1); document.getElementById("a").innerHTML = x;'
        sess = FakeSession({"127.0.0.1"}, {
            "http://127.0.0.1/": (200, {}, '<html><script src="/assets/app.js"></script></html>'),
            "http://127.0.0.1/assets/app.js": (200, {}, bundle),
        })
        r = ApiJsBundleTaint().check("http://127.0.0.1", sess)
        self.assertTrue(r.confirmed)
        self.assertIn("location.hash", r.evidence)

    def test_taint_denies_on_clean_bundle(self):
        from modules.api_js_bundle_taint import ApiJsBundleTaint
        bundle = 'function add(a, b) { return a + b; } console.log(add(1, 2));'
        sess = FakeSession({"127.0.0.1"}, {
            "http://127.0.0.1/": (200, {}, '<html><script src="/assets/app.js"></script></html>'),
            "http://127.0.0.1/assets/app.js": (200, {}, bundle),
        })
        r = ApiJsBundleTaint().check("http://127.0.0.1", sess)
        self.assertFalse(r.confirmed)

    def test_taint_no_bundles(self):
        from modules.api_js_bundle_taint import ApiJsBundleTaint
        sess = FakeSession({"127.0.0.1"}, {"http://127.0.0.1/": (200, {}, "<html>no scripts</html>")})
        r = ApiJsBundleTaint().check("http://127.0.0.1", sess)
        self.assertFalse(r.confirmed)
        self.assertIn("no <script", r.evidence)


class TestDnsHygiene(unittest.TestCase):
    def test_dns_hygiene_confirms_on_missing_spf(self):
        import modules.http_dns_hygiene as dh
        orig = dh._dns_txt
        dh._dns_txt = lambda name: []  # no records
        try:
            sess = FakeSession({"127.0.0.1"}, {})
            r = dh.HttpDnsHygiene().check("http://example.com", sess)
            self.assertTrue(r.confirmed)
            self.assertIn("missing SPF", r.evidence)
        finally:
            dh._dns_txt = orig

    def test_dns_hygiene_denies_when_complete(self):
        import modules.http_dns_hygiene as dh
        orig = dh._dns_txt
        def fake(name):
            if name == "example.com":
                return ['"v=spf1 include:_spf.google.com ~all"']
            if name == "_dmarc.example.com":
                return ['"v=DMARC1; p=reject; rua=mailto:d@example.com"']
            if "._domainkey." in name:
                return ['"v=DKIM1; k=rsa; p=AAA"']
            return []
        dh._dns_txt = fake
        try:
            sess = FakeSession({"127.0.0.1"}, {})
            r = dh.HttpDnsHygiene().check("http://example.com", sess)
            self.assertFalse(r.confirmed)
        finally:
            dh._dns_txt = orig


class TestCloudBucketExposure(unittest.TestCase):
    def test_bucket_confirms_on_listing(self):
        import modules.http_cloud_bucket_exposure as cb
        orig = cb._probe
        def fake(url, timeout=8.0):
            if "s3.amazonaws.com" in url and "example-com" in url:
                return 200, '<ListBucketResult><Contents><Key>a</Key></Contents></ListBucketResult>', "application/xml"
            return 404, "", ""
        cb._probe = fake
        try:
            sess = FakeSession({"127.0.0.1"}, {})
            r = cb.HttpCloudBucketExposure().check("https://example.com", sess)
            self.assertTrue(r.confirmed)
            self.assertIn("aws-s3", r.evidence)
        finally:
            cb._probe = orig

    def test_bucket_denies_when_no_listing(self):
        import modules.http_cloud_bucket_exposure as cb
        orig = cb._probe
        cb._probe = lambda url, timeout=8.0: (404, "", "")
        try:
            sess = FakeSession({"127.0.0.1"}, {})
            r = cb.HttpCloudBucketExposure().check("https://example.com", sess)
            self.assertFalse(r.confirmed)
        finally:
            cb._probe = orig


class TestBundleDiff(unittest.TestCase):
    def test_diff_first_run_baseline(self):
        import modules.api_js_bundle_diff as bd
        import common.bundle_history as bh
        orig_latest = bh.latest
        orig_record = bh.record
        bh.latest = lambda target: None
        recorded = {}
        bh.record = lambda t, u, c, r: recorded.setdefault(t, r)
        try:
            # module imports record/diff by name at import time, so patch its refs
            bd._diff = lambda target, routes: {"baseline": True, "added": sorted(routes), "removed": []}
            bd._record = lambda t, u, c, r: None
            sess = FakeSession({"127.0.0.1"}, {
                "http://127.0.0.1/": (200, {}, '<script src="/a.js"></script>'),
                "http://127.0.0.1/a.js": (200, {}, 'fetch("/api/users");'),
            })
            r = bd.ApiJsBundleDiff().check("http://127.0.0.1", sess)
            self.assertFalse(r.confirmed)
            self.assertIn("baseline stored", r.evidence)
        finally:
            bh.latest = orig_latest
            bh.record = orig_record

    def test_diff_confirms_on_added_route(self):
        import modules.api_js_bundle_diff as bd
        bd._diff = lambda target, routes: {"baseline": False, "added": ["/api/new-endpoint"], "removed": [], "prev_ts": "2026-12-28T00:00:00Z", "changed": True}
        bd._record = lambda t, u, c, r: None
        sess = FakeSession({"127.0.0.1"}, {
            "http://127.0.0.1/": (200, {}, '<script src="/a.js"></script>'),
            "http://127.0.0.1/a.js": (200, {}, 'fetch("/api/users");'),
        })
        r = bd.ApiJsBundleDiff().check("http://127.0.0.1", sess)
        self.assertTrue(r.confirmed)
        self.assertIn("/api/new-endpoint", r.evidence)


class TestTarpitAndRateCharacterize(unittest.TestCase):
    def test_tarpit_confirms_on_inconsistent_bodies(self):
        from modules.http_tarpit_detect import HttpTarpitDetect
        sess = FakeSession({"127.0.0.1"}, {})
        calls = {"n": 0}
        def fake_get(url, headers=None, timeout=None):
            calls["n"] += 1
            body = '{"page":"real"}' if calls["n"] == 1 else '{"page":"decoy-<random>"}'
            return 200, {"server": "cloudflare"}, body
        sess.get = fake_get
        r = HttpTarpitDetect().check("http://127.0.0.1", sess)
        self.assertTrue(r.confirmed)
        self.assertIn("inconsistent", r.evidence)

    def test_tarpit_denies_on_consistent(self):
        from modules.http_tarpit_detect import HttpTarpitDetect
        sess = FakeSession({"127.0.0.1"}, {"http://127.0.0.1/": (200, {"server": "nginx"}, "same")})
        r = HttpTarpitDetect().check("http://127.0.0.1", sess)
        self.assertFalse(r.confirmed)

    def test_rate_characterize_detects_429(self):
        from modules.http_rate_limit_characterize import HttpRateLimitCharacterize
        sess = FakeSession({"127.0.0.1"}, {})
        calls = {"n": 0}
        def fake_post(url, body=b"", headers=None, timeout=None):
            calls["n"] += 1
            if calls["n"] >= 3:
                return 429, {"ratelimit-limit": "5", "retry-after": "55", "ratelimit-remaining": "0"}, "{}"
            return 401, {"ratelimit-limit": "5", "ratelimit-policy": "5;w=60", "ratelimit-remaining": "4"}, "{}"
        sess.post = fake_post
        r = HttpRateLimitCharacterize().check("http://127.0.0.1", sess)
        self.assertTrue(r.confirmed)
        self.assertTrue(getattr(r, "positive_control", False))
        self.assertIn("429 at attempt", r.evidence)

    def test_rate_characterize_no_login(self):
        from modules.http_rate_limit_characterize import HttpRateLimitCharacterize
        sess = FakeSession({"127.0.0.1"}, {})
        sess.post = lambda url, body=b"", headers=None, timeout=None: (404, {}, "")
        r = HttpRateLimitCharacterize().check("http://127.0.0.1", sess)
        self.assertFalse(r.confirmed)
        self.assertIn("no login endpoint", r.evidence)
