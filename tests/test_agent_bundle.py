"""Agent installer settings and the Linux bundle (watchpost/agent_bundle.py)."""

import http.server
import io
import ssl
import tarfile
import threading
import unittest
from pathlib import Path

from tests import certgen
from tests.helpers import ServerTestCase

ROOT = Path(__file__).resolve().parent.parent
NAME = "siem.example.internal"


class AgentBundleTests(ServerTestCase):
    def config_overrides(self):
        self.ca_file = Path(self.tmp.name) / "agents-ca.pem"
        return {"agent_ca": str(self.ca_file)}

    def setUp(self):
        super().setUp()
        self.make_certificates()
        self.admin = self.client("admin")
        self.port = self.tls_endpoint()

    @classmethod
    def setUpClass(cls):
        cls.keys = [certgen.Key() for _ in range(3)]

    def make_certificates(self):
        ca, server, other = self.keys
        certgen.write(self.tmp.name, self.ca_file.name, certgen.certificate("Test CA", ca, ca=True))
        self.other_ca = certgen.certificate("Other CA", other, ca=True)
        self.server_key = certgen.write(self.tmp.name, "server.key", server.pem())
        self.server_cert = certgen.write(self.tmp.name, "server.pem",
                                         certgen.certificate(NAME, server, "Test CA", ca, names=(NAME,)))

    def tls_endpoint(self):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(self.server_cert, self.server_key)
        endpoint = http.server.ThreadingHTTPServer(("127.0.0.1", 0), http.server.BaseHTTPRequestHandler)
        endpoint.handle_error = lambda *args: None
        endpoint.socket = context.wrap_socket(endpoint.socket, server_side=True)
        threading.Thread(target=endpoint.serve_forever, daemon=True).start()
        self.addCleanup(endpoint.server_close)
        self.addCleanup(endpoint.shutdown)
        return endpoint.server_address[1]

    def save(self, **body):
        return self.admin.post("/api/agents/settings", {"fqdn": NAME, "port": self.port, "ip": "", **body})

    def bundle(self):
        with self.admin.opener.open(self.base + "/api/agents/linux-installer") as response:
            self.assertEqual(response.headers["Content-Disposition"], 'attachment; filename="watchpost-agent-linux.tar.gz"')
            return tarfile.open(fileobj=io.BytesIO(response.read()), mode="r:gz")

    def test_only_admins(self):
        for user in ("analyst", None):
            client = self.client(user)
            for status in (client.get("/api/agents")[0], client.get("/api/agents/linux-installer")[0],
                           client.post("/api/agents/settings", {"fqdn": NAME})[0]):
                self.assertIn(status, (401, 403))

    def test_nothing_to_download_before_setup(self):
        self.assertEqual(self.admin.get("/api/agents")[1]["check"]["status"], "not_set_up")
        self.assertEqual(self.admin.get("/api/agents/linux-installer")[0], 409)
        self.assertEqual(self.save()[0], 200)
        self.ca_file.unlink()
        self.assertFalse(self.admin.get("/api/agents")[1]["ca_found"])
        self.assertEqual(self.admin.get("/api/agents/linux-installer")[0], 409)

    def test_settings_are_checked_against_the_live_certificate(self):
        status, data, _ = self.save(fqdn=f" {NAME.upper()} ", ip="192.0.2.10")
        self.assertEqual((status, data["fqdn"], data["ip"], data["check"]["status"]), (200, NAME, "192.0.2.10", "ok"))
        status, data, _ = self.save(fqdn="other.example.internal")
        self.assertEqual(status, 400)
        self.assertIn(NAME, data["error"])
        self.assertEqual(self.admin.get("/api/agents")[1]["fqdn"], NAME)   # the refused name was not stored
        self.ca_file.write_text(self.other_ca)
        self.assertEqual(self.admin.get("/api/agents")[1]["check"]["status"], "untrusted")

    def test_values_that_would_reach_the_root_script_are_refused(self):
        for bad in ({"fqdn": "siem"}, {"fqdn": 'a.b"; id; "'}, {"fqdn": "a.b\nid"}, {"fqdn": "$(id).example.com"},
                    {"fqdn": "192.0.2.1"}, {"fqdn": "https://a.example.com"}, {"fqdn": None}, {"port": 0}, {"port": "8443"},
                    {"port": True}, {"ip": "1.2.3.4; id"}, {"ip": "127.0.0.1"}, {"ip": "fe80::1%$(id)"}, {"extra": 1}):
            with self.subTest(bad=bad):
                self.assertEqual(self.save(**bad)[0], 400)

    def test_bundle_contents(self):
        self.ca_file.write_text(self.ca_file.read_text() + Path(self.server_key).read_text())   # a careless CA file
        self.assertEqual(self.save(ip="192.0.2.10")[0], 200)
        with self.bundle() as tar:
            files = {m.name: (m.mode, tar.extractfile(m).read()) for m in tar.getmembers()}
        self.assertEqual(set(files), {f"watchpost-agent/{n}" for n in ("install.sh", "shipper.py", "ca.pem")})
        mode, script = files["watchpost-agent/install.sh"]
        self.assertEqual(mode, 0o755)
        for line in (f'SERVER_NAME="{NAME}"', f'SERVER_PORT="{self.port}"', 'SERVER_IP="192.0.2.10"'):
            self.assertIn(line.encode(), script)
        self.assertNotIn(b"@@", script)
        for _, body in files.values():
            self.assertNotIn(b"\r", body)
            self.assertNotIn(b"PRIVATE KEY", body)
        shipper = (ROOT / "scripts" / "shipper.py").read_bytes().replace(b"\r\n", b"\n")
        self.assertEqual(files["watchpost-agent/shipper.py"][1], shipper)
        actions = [row["action"] for row in self.admin.get("/api/audit")[1]]
        self.assertIn("agent_bundle_downloaded", actions)
        self.assertIn("agent_settings_updated", actions)


if __name__ == "__main__":
    unittest.main()
