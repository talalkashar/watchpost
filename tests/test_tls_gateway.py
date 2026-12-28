"""scripts/tls_gateway.py: shippers reach the upload route over TLS, and nothing else is reachable."""

import http.client
import socket
import ssl
import threading
import unittest
from contextlib import redirect_stderr
from io import StringIO
from pathlib import Path

from scripts import shipper, tls_gateway
from tests import certgen
from tests.helpers import ServerTestCase

UPLOAD = "/api/ingest/upload"


class TlsGatewayTests(ServerTestCase):
    @classmethod
    def setUpClass(cls):
        cls.ca_key, cls.key = certgen.Key(), certgen.Key()

    def config_overrides(self):
        return {"trust_proxy": True}

    def setUp(self):
        super().setUp()
        quiet = redirect_stderr(StringIO())
        quiet.__enter__()
        self.addCleanup(quiet.__exit__, None, None, None)
        self.ca = certgen.write(self.tmp.name, "ca.pem", certgen.certificate("Test CA", self.ca_key, ca=True))
        cert = certgen.write(self.tmp.name, "server.pem",
                             certgen.certificate("localhost", self.key, "Test CA", self.ca_key, names=("localhost",)))
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, certgen.write(self.tmp.name, "server.key", self.key.pem()))
        self.gateway = tls_gateway.Gateway(("127.0.0.1", 0), context, self.server.server_address[1])
        self.port = self.gateway.server_address[1]
        threading.Thread(target=self.gateway.serve_forever, daemon=True).start()
        self.addCleanup(self.gateway.server_close)
        self.addCleanup(self.gateway.shutdown)
        self.token = self.client("admin").post("/api/tokens", {"name": "agent"})[1]["token"]

    def ask(self, method, path, body=None, headers=None):
        connection = http.client.HTTPSConnection("localhost", self.port, timeout=10,
                                                 context=ssl.create_default_context(cafile=self.ca))
        try:
            connection.request(method, path, body, headers or {})
            return connection.getresponse().status
        finally:
            connection.close()

    def test_the_shipper_delivers_through_it(self):
        log = Path(self.tmp.name) / "auth.log"
        log.write_text("2026-09-28T10:00:01+00:00 web01 sshd[1]: Failed password for bob from 203.0.113.50 port 5000 ssh2\n")
        sender = shipper.Shipper(f"https://localhost:{self.port}", self.token, [(str(log), "authlog", "web01-auth")],
                                 Path(self.tmp.name) / "positions.json", from_start=True, cafile=self.ca)
        self.addCleanup(sender.close)
        self.assertEqual(sender.ship_once(max_retries=0), 1)
        self.assertEqual(self.client("analyst").get("/api/events?source=web01-auth")[1]["total"], 1)

    def test_only_uploads_pass(self):
        for method, path in (("GET", "/"), ("GET", "/api/health"), ("POST", "/api/auth/login"), ("GET", UPLOAD),
                             ("POST", UPLOAD + "/../../tokens"), ("DELETE", UPLOAD)):
            with self.subTest(method=method, path=path):
                self.assertEqual(self.ask(method, path, b"" if method == "POST" else None), 403)
        self.assertEqual(self.ask("POST", UPLOAD, b"x", {"Authorization": "Bearer wp_wrong"}), 401)

    def test_unclear_and_oversize_bodies_are_refused(self):
        self.assertEqual(self.ask("POST", UPLOAD, iter([b"x"]), {"Transfer-Encoding": "chunked"}), 400)
        self.assertEqual(self.ask("POST", UPLOAD, None, {"Content-Length": str(tls_gateway.MAX_BODY + 1)}), 413)

    def test_a_silent_connection_does_not_block_others(self):
        with socket.create_connection(("127.0.0.1", self.port)):
            self.assertEqual(self.ask("GET", "/"), 403)

    def test_watchpost_down_is_a_retryable_error(self):
        with socket.socket() as unused:
            unused.bind(("127.0.0.1", 0))
            self.gateway.watchpost_port = unused.getsockname()[1]
            self.assertEqual(self.ask("POST", UPLOAD, b"x"), 502)


if __name__ == "__main__":
    unittest.main()
