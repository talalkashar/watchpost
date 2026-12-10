"""The public live landing: a password-free viewer door and an aggregate-only pulse, both off by default."""

import ipaddress
import json
import re
import sqlite3

from tests.helpers import Client, ServerTestCase
from tests.test_events_omitted import add_incident
from tests.test_gap_22 import add_alert, add_event
from watchpost import graph, public

IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
IPV6 = re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:])")


class PublicDemoOffTests(ServerTestCase):
    def test_both_routes_are_404_by_default(self):
        self.assertFalse(self.config.public_demo)
        anon = Client(self.base)
        self.assertEqual(anon.get("/api/auth/demo")[:2], (200, {"available": False}))
        self.assertEqual(anon.get("/api/public/pulse")[0], 404)
        self.assertEqual(anon.post("/api/auth/demo")[0], 404)
        self.assertEqual(anon.get("/api/dashboard")[0], 401)
        self.assertEqual(anon.get("/api/dashboard/investigation")[0], 401)


class PublicDemoNoViewerTests(ServerTestCase):
    def config_overrides(self):
        return {"public_demo": True}

    def setUp(self):
        super().setUp()
        with sqlite3.connect(self.db_path) as conn:  # an install that never created the demo viewer
            conn.execute("DELETE FROM users WHERE username = 'viewer'")

    def test_demo_without_viewer_is_404(self):
        self.assertEqual(Client(self.base).get("/api/auth/demo")[:2], (200, {"available": False}))
        self.assertEqual(Client(self.base).post("/api/auth/demo")[0], 404)


class PublicDemoTests(ServerTestCase):
    def config_overrides(self):
        return {"public_demo": True}

    def setUp(self):
        super().setUp()
        public.clear_cache()

    def test_demo_session_is_read_only_viewer(self):
        anon = Client(self.base)
        status, availability, headers = anon.get("/api/auth/demo")
        self.assertEqual((status, availability), (200, {"available": True}))
        self.assertNotIn("Set-Cookie", headers)
        status, data, headers = anon.post("/api/auth/demo")
        self.assertEqual(status, 200, data)
        self.assertEqual(data["user"], {"username": "viewer", "role": "viewer"})
        self.assertIs(data["demo_session"], True)
        self.assertIn("wp_session=", headers.get("Set-Cookie", ""))
        anon.csrf = data["csrf_token"]
        self.assertEqual(anon.get("/api/dashboard")[0], 200)
        self.assertEqual(anon.get("/api/auth/me")[1]["user"]["role"], "viewer")
        self.assertIs(anon.get("/api/auth/me")[1]["demo_session"], True)
        self.assertNotIn("demo_session", self.client("viewer").get("/api/auth/me")[1])
        self.assertEqual(anon.post("/api/demo/load", {"force": True})[0], 403)
        self.assertEqual(anon.post("/api/alerts/1/status", {"status": "resolved"})[0], 403)

    def test_demo_session_is_audited_and_short(self):
        status, _, headers = Client(self.base).post("/api/auth/demo")
        self.assertEqual(status, 200)
        self.assertIn("Max-Age=7200", headers["Set-Cookie"].split("; "))
        with sqlite3.connect(self.db_path) as conn:
            detail = conn.execute("SELECT detail FROM audit_log WHERE action = 'login' ORDER BY id DESC LIMIT 1").fetchone()[0]
            created, expires = conn.execute(
                "SELECT created_at, expires_at FROM sessions ORDER BY rowid DESC LIMIT 1").fetchone()
        self.assertEqual(json.loads(detail), {"via": "public_demo"})
        from watchpost.db import parse_iso
        self.assertLessEqual((parse_iso(expires) - parse_iso(created)).total_seconds(), 7200 + 1)

    def test_demo_cookie_respects_shorter_configured_lifetime(self):
        self.config.session_ttl_seconds = 90
        status, _, headers = self.client().post("/api/auth/demo")
        self.assertEqual(status, 200)
        self.assertIn("Max-Age=90", headers["Set-Cookie"].split("; "))

    def test_browser_demo_entry_requires_json_even_for_an_empty_body(self):
        client = self.client()
        for metadata in ({"Origin": self.base}, {"Sec-Fetch-Site": "same-origin"}):
            with self.subTest(metadata=metadata):
                status, _, headers = client.post("/api/auth/demo", raw=b"", headers=metadata)
                self.assertEqual(status, 415)
                self.assertNotIn("Set-Cookie", headers)
        self.assertEqual(client.post("/api/auth/demo", {}, headers={"Origin": self.base})[0], 200)
        self.assertEqual(client.post("/api/auth/demo", raw=b"")[0], 200)

    def test_existing_demo_requires_public_mode_but_password_session_does_not(self):
        demo = self.client()
        password = self.client("viewer")
        self.assertEqual(demo.post("/api/auth/demo")[0], 200)
        self.config.public_demo = False
        self.assertEqual(demo.get("/api/dashboard")[0], 401)
        self.assertEqual(password.get("/api/dashboard")[0], 200)
        self.assertEqual(password.get("/api/auth/sessions")[0], 200)

    def test_existing_demo_requires_an_eligible_viewer(self):
        for change in ("role = 'analyst'", "totp_secret = 'enabled'", "username = 'other'", "disabled = 1"):
            with self.subTest(change=change), sqlite3.connect(self.db_path) as conn:
                demo = self.client()
                self.assertEqual(demo.post("/api/auth/demo")[0], 200)
                conn.execute("UPDATE users SET " + change + " WHERE username = 'viewer'")
                conn.commit()
                self.assertEqual(demo.get("/api/auth/me")[0], 401)
                conn.execute("UPDATE users SET username = 'viewer', role = 'viewer', disabled = 0, totp_secret = NULL"
                             " WHERE username IN ('viewer', 'other')")

    def test_account_security_is_private_to_password_viewer(self):
        demo = self.client()
        password = self.client("viewer")
        self.assertEqual(demo.post("/api/auth/demo")[0], 200)
        for path in ("/api/auth/sessions", "/api/auth/mfa/status"):
            with self.subTest(path=path):
                self.assertEqual(demo.get(path)[0], 403)
                self.assertEqual(password.get(path)[0], 200)
        self.assertTrue(any(session["current"] for session in password.get("/api/auth/sessions")[1]))

    def test_demo_does_not_touch_the_lockout_counter(self):
        anon = Client(self.base)
        for _ in range(2):
            self.assertEqual(anon.login("viewer", "wrong-password-xx")[0], 401)
        self.assertEqual(anon.post("/api/auth/demo")[0], 200)
        with sqlite3.connect(self.db_path) as conn:
            failed = conn.execute("SELECT failed_logins FROM users WHERE username = 'viewer'").fetchone()[0]
        self.assertEqual(failed, 2)

    def test_demo_refused_for_mfa_or_disabled_viewer(self):
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("UPDATE users SET totp_secret = 'JBSWY3DPEHPK3PXP' WHERE username = 'viewer'")
        self.assertEqual(Client(self.base).post("/api/auth/demo")[0], 404)
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("UPDATE users SET totp_secret = NULL, disabled = 1 WHERE username = 'viewer'")
        self.assertEqual(Client(self.base).post("/api/auth/demo")[0], 404)

    def test_demo_is_rate_limited(self):
        anon = Client(self.base)
        codes = [anon.post("/api/auth/demo")[0] for _ in range(11)]
        self.assertEqual(codes[:10], [200] * 10)
        self.assertEqual(codes[10], 429)

    def test_city_incident_uses_distinct_evidence_across_source_addresses(self):
        viewer = self.client("viewer")
        with sqlite3.connect(self.db_path) as conn:
            six = [add_event(conn, n, src_ip=ip) for ip in ("192.0.2.1", "192.0.2.2") for n in range(3)]
            first = add_incident(conn, [add_alert(conn, six)])
            four = [add_event(conn, n, src_ip="192.0.2.3") for n in range(4)]
            # A second alert references the same four events.
            second = add_incident(conn, [add_alert(conn, four), add_alert(conn, four)])

        def northhaven_incident():
            public.clear_cache()
            status, data, _ = viewer.get("/api/dashboard/investigation")
            self.assertEqual(status, 200, data)
            return next(arc["incident"] for arc in data["arcs"] if arc["city"] == "Northhaven")

        self.assertEqual(northhaven_incident(), first)
        with sqlite3.connect(self.db_path) as conn:
            tied = [add_event(conn, n, src_ip="192.0.2.4") for n in range(2)]
            conn.execute("INSERT INTO incident_alerts(alert_id, incident_id, added_at) VALUES (?,?,CURRENT_TIMESTAMP)",
                         (add_alert(conn, tied), second))
        self.assertEqual(northhaven_incident(), second)

    def test_pulse_has_aggregates_and_no_identities(self):
        admin = self.client("admin")
        self.assertEqual(admin.post("/api/demo/load")[0], 200)
        public.clear_cache()
        status, pulse, headers = Client(self.base).get("/api/public/pulse")
        self.assertEqual(status, 200, pulse)
        self.assertEqual(headers.get("Cache-Control"), "no-store")
        self.assertGreater(pulse["kpis"]["events"], 0)
        self.assertGreater(pulse["kpis"]["open"], 0)
        self.assertEqual(pulse["hq"]["name"], "Riverton HQ")
        self.assertTrue(pulse["arcs"])
        self.assertTrue(pulse["graph"]["nodes"])
        for arc in pulse["arcs"]:
            self.assertEqual(set(arc), {"city", "lat", "lon", "count", "severity", "incident"})
        for node in pulse["graph"]["nodes"]:
            self.assertLessEqual(set(node), {"type", "severity", "incident", "city"})

        text = json.dumps(pulse)
        self.assertIsNone(IPV4.search(text), IPV4.search(text) and IPV4.search(text).group())
        for match in IPV6.findall(text):
            with self.assertRaises(ValueError, msg=match):
                ipaddress.ip_address(match)
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            snap = graph.snapshot(conn)
            titles = [r[0] for r in conn.execute("SELECT title FROM alerts")]
            messages = [r[0] for r in conn.execute("SELECT message FROM events WHERE message != '' LIMIT 200")]
        labels = {n["label"] for n in snap["nodes"] if n["type"] in ("user", "host", "src_ip", "incident")}
        labels |= {n["title"] for n in snap["nodes"] if n["type"] == "alert"}
        for value in sorted(labels | set(titles) | set(messages)):
            if value:  # no stored identity or free text appears as a value
                self.assertNotIn(json.dumps(value), text, value)
