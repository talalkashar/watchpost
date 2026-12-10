"""HTTP response policy, streaming credentials, and bounded diagnostic work."""

import contextlib
import io
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from email.message import Message
from http.cookies import CookieError
from types import SimpleNamespace
from unittest.mock import patch

from tests.helpers import ServerTestCase, VIEWER_PW
from watchpost import health, simulate, stream
from watchpost.server import ApiError, Handler, SECURITY_HEADERS, body_json, ingest_json, rule_backtest


class HttpSecurityTests(ServerTestCase):
    def test_unparseable_cookie_is_treated_as_signed_out(self):
        with patch("watchpost.server.SimpleCookie", side_effect=CookieError):
            self.assertEqual(self.client().get("/api/auth/me")[0], 401)
            self.assertEqual(self.client().get("/api/health")[0], 200)

    def test_invalid_request_target_gets_a_private_client_error(self):
        with patch("watchpost.server.urlparse", side_effect=ValueError):
            for method in ("GET", "OPTIONS"):
                status, body, headers = self.client().request(method, "/api/health")
                self.assertEqual((status, body), (400, {"error": "Bad Request"}))
                self.assertEqual(headers["Cache-Control"], "no-store")
                self.assertEqual(headers["Connection"], "close")

    def test_content_length_is_bounded_before_integer_conversion(self):
        req = SimpleNamespace(headers=Message(), app=self.app)
        req.headers["Content-Length"] = "9" * 5000
        self.assertGreater(Handler._content_length(req), self.config.max_upload_bytes)
        req.headers.replace_header("Content-Length", "0" * 5000 + "12")
        self.assertEqual(Handler._content_length(req), 12)

    def test_non_ascii_csrf_header_gets_the_normal_denial(self):
        analyst = self.client("analyst")
        status, body, _ = analyst.post("/api/auth/logout", headers={"X-CSRF-Token": "é"})
        self.assertEqual((status, body), (403, {"error": "missing or invalid CSRF token"}))
        self.assertEqual(analyst.get("/api/auth/me")[0], 200)

    def test_json_parser_limits_get_validation_responses(self):
        request = SimpleNamespace(body=b"{}", query={})
        with patch("watchpost.server.json.loads", side_effect=ValueError("decoder limit")):
            for handler, args in ((body_json, ()), (ingest_json, ()), (rule_backtest, ("rule",))):
                with self.subTest(handler=handler.__name__), self.assertRaises(ApiError) as caught:
                    handler(request, *args)
                self.assertEqual(caught.exception.status, 400)

    def test_numeric_query_fields_report_validation_errors(self):
        analyst = self.client("analyst")
        self.assertEqual(analyst.post("/api/ingest/upload?year=%C2%B2", raw=b"source",
                                      headers={"Content-Type": "text/plain"})[0], 400)
        self.assertEqual(analyst.get("/api/rules/ssh_bruteforce/backtest?days=%C2%B2")[0], 400)

    def test_headers_on_secure_deployments_include_framework_errors(self):
        viewer = self.client("viewer")
        self.app.config.secure_cookies = True
        for path, method, status in (("/", "GET", 200), ("/app.js", "GET", 200),
                                     ("/api/auth/me", "GET", 401), ("/missing", "GET", 404),
                                     ("/", "HEAD", 501)):
            with self.subTest(path=path, method=method):
                req = urllib.request.Request(self.base + path, method=method)
                try:
                    response = urllib.request.urlopen(req)
                except urllib.error.HTTPError as exc:
                    response = exc
                with response:
                    self.assertEqual(response.status, status)
                    self.assertEqual(response.headers.get_all("Strict-Transport-Security"), ["max-age=31536000"])
                    for key, value in SECURITY_HEADERS.items():
                        self.assertEqual(response.headers.get_all(key), [value])
                    if status >= 400:
                        self.assertEqual(response.headers["Cache-Control"], "no-store")
        status, _, headers = self.client().post("/api/auth/login", {"username": "viewer", "password": VIEWER_PW})
        self.assertEqual(status, 200)
        flags = set(headers["Set-Cookie"].split("; ")[1:])
        self.assertTrue({"Path=/", "Secure", "HttpOnly", "SameSite=Strict"} <= flags)
        self.assertFalse(any(flag.startswith("Domain=") for flag in flags))
        with viewer.opener.open(self.base + "/api/rules/export") as response:
            self.assertIn("attachment", response.headers["Content-Disposition"])
            self.assertEqual(response.headers["Cache-Control"], "no-store")
            self.assertEqual(response.headers["Strict-Transport-Security"], "max-age=31536000")
        self.app.config.secure_cookies = False
        with urllib.request.urlopen(self.base) as response:
            self.assertIsNone(response.headers["Strict-Transport-Security"])

    def test_stream_closes_after_logout_and_bearer_revocation(self):
        admin = self.client("admin")
        status, token, _ = admin.post("/api/tokens", {"name": "stream-reader", "role": "viewer",
                                                     "capabilities": ["read"]})
        self.assertEqual(status, 201)
        token_id = admin.get("/api/tokens")[1][0]["id"]
        for kind in ("session", "bearer"):
            with self.subTest(kind=kind):
                client = self.client("analyst") if kind == "session" else self.client()
                headers = {} if kind == "session" else {"Authorization": "Bearer " + token["token"]}
                request = urllib.request.Request(self.base + "/api/stream", headers=headers)
                with client.opener.open(request, timeout=5) as response:
                    self.assertEqual(response.headers["Cache-Control"], "no-store")
                    for key, value in SECURITY_HEADERS.items():
                        self.assertEqual(response.headers.get_all(key), [value])
                    for _ in range(2):  # hello and initial health
                        while (line := response.readline()) and line != b"\n":
                            pass
                        self.assertTrue(line)
                    if kind == "session":
                        self.assertEqual(client.post("/api/auth/logout")[0], 200)
                    else:
                        self.assertEqual(admin.post(f"/api/tokens/{token_id}/revoke")[0], 200)
                    stream.BROKER.publish("health", {"partial": True})
                    self.assertEqual(response.readline(), b"")

    def test_public_probes_are_coalesced_and_refresh_after_expiry(self):
        snapshot = self.app.health_snapshot
        with patch.object(health, "_builtin_checks", wraps=health._builtin_checks) as checks:
            with ThreadPoolExecutor(max_workers=2) as pool:
                reports = list(pool.map(lambda _: snapshot.report(), range(2)))
            self.assertEqual(reports[0]["status"], reports[1]["status"])
            self.assertEqual(checks.call_count, 1)
            snapshot.expires = 0
            snapshot.report()
            self.assertEqual(checks.call_count, 2)

    def test_simulator_keeps_batches_at_configured_https_destination(self):
        handler = simulate.NoIngestRedirect()
        self.assertIsNone(handler.redirect_request(None, None, 302, "Found", {}, "https://example.invalid/"))
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit), \
                patch("urllib.request.build_opener", side_effect=AssertionError("transport opened")):
            simulate.main(["--url", "http://example.invalid", "--allow-remote", "--token", "test"])
