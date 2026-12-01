"""Tests for the HTTP admin API using Flask's test client (no network)."""

from __future__ import annotations

import logging
import time
import unittest

from dhcpy import web
from dhcpy.client import ClientCore
from dhcpy.config import ClientConfig, ClientPortConfig, Endpoint
from dhcpy.labnet import build_components
logging.getLogger("werkzeug").setLevel(logging.ERROR)


class WebApiTests(unittest.TestCase):
    def setUp(self):
        self.server, self.relay, self.client = build_components((28181, 28182, 28180))
        self.server.start()
        self.relay.start()
        self.client.start()
        self.client_app = web.create_app(
            self.client,
            "client",
            "client test",
            {"relay": "http://127.0.0.1:1", "server": "http://127.0.0.1:1"},
        )
        self.relay_app = web.create_app(self.relay, "relay", "relay test", {})
        self.server_app = web.create_app(self.server, "server", "server test", {})

    def tearDown(self):
        self.client.stop()
        self.relay.stop()
        self.server.stop()

    def test_index_pages_render(self):
        for app, role in (
            (self.client_app, "client"),
            (self.relay_app, "relay"),
            (self.server_app, "server"),
        ):
            response = app.test_client().get("/")
            self.assertEqual(response.status_code, 200)
            body = response.get_data(as_text=True)
            self.assertIn(f"role: {role}", body)
            self.assertIn("<script>", body)

    def test_health(self):
        payload = self.client_app.test_client().get("/api/health").get_json()
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["role"], "client")

    def test_relay_bind_endpoint(self):
        client = self.relay_app.test_client()
        response = client.post("/api/bind", json={"port": "a", "vlan": 20})
        self.assertEqual(response.status_code, 200)
        body = response.get_json()
        self.assertTrue(body["ok"])
        self.assertEqual(body["binding"]["vlan"], 20)
        self.assertEqual(body["binding"]["port"], "A")

    def test_relay_bind_validation(self):
        client = self.relay_app.test_client()
        self.assertEqual(client.post("/api/bind", json={"port": "A"}).status_code, 400)
        bad = client.post("/api/bind", json={"port": "A", "vlan": 99})
        self.assertEqual(bad.status_code, 400)
        self.assertFalse(bad.get_json()["ok"])

    def test_server_delay_endpoint(self):
        client = self.server_app.test_client()
        self.assertTrue(client.post("/api/delay", json={"seconds": 3}).get_json()["ok"])
        self.assertEqual(self.server.delay.state()["one_shot"], 3)
        self.assertTrue(client.post("/api/delay/clear", json={}).get_json()["ok"])
        self.assertEqual(self.server.delay.state(), {"one_shot": None, "sticky": 0.0})

    def test_server_delay_bounds(self):
        client = self.server_app.test_client()
        self.assertEqual(client.post("/api/delay", json={"seconds": -1}).status_code, 400)
        self.assertEqual(client.post("/api/delay", json={"seconds": 61}).status_code, 400)

    def test_server_sendfail_endpoint(self):
        client = self.server_app.test_client()
        body = client.post("/api/sendfail", json={"times": 2}).get_json()
        self.assertTrue(body["ok"])
        self.assertEqual(self.server.sendfail.state(), {"remaining": 2, "sticky": False})
        self.assertTrue(client.post("/api/sendfail", json={"sticky": True}).get_json()["ok"])
        self.assertTrue(self.server.sendfail.state()["sticky"])
        self.assertTrue(client.post("/api/sendfail/clear", json={}).get_json()["ok"])
        self.assertEqual(self.server.sendfail.state(), {"remaining": 0, "sticky": False})

    def test_server_sendfail_bounds(self):
        client = self.server_app.test_client()
        self.assertEqual(client.post("/api/sendfail", json={"times": 0}).status_code, 400)
        self.assertEqual(client.post("/api/sendfail", json={"times": 101}).status_code, 400)

    def test_client_discover_and_state(self):
        client = self.client_app.test_client()
        response = client.post("/api/client/discover", json={"port": "A", "xid": "0xCAFE0001"})
        self.assertEqual(response.status_code, 200)
        sent = response.get_json()["sent"]
        self.assertEqual(sent["xid"], "0xcafe0001")
        deadline = time.time() + 5
        while time.time() < deadline:
            state = client.get("/api/state").get_json()
            if state["ports"]["A"]["offers"]:
                break
            time.sleep(0.02)
        state = client.get("/api/state").get_json()
        offer = state["ports"]["A"]["offers"][0]
        self.assertEqual(offer["yiaddr"], "10.10.10.100")
        self.assertEqual(offer["domain"], "vlan10.lab")

    def test_client_concurrent_reports_spread(self):
        client = self.client_app.test_client()
        body = client.post("/api/client/concurrent", json={"xid": "0xCAFE0002"}).get_json()
        self.assertTrue(body["ok"])
        self.assertEqual(len(body["sent"]), 2)
        self.assertIn("spread_ms", body)

    def test_client_rejects_bad_input(self):
        client = self.client_app.test_client()
        self.assertEqual(
            client.post("/api/client/discover", json={"port": "A", "xid": "zzz"}).status_code, 400
        )
        self.assertEqual(client.post("/api/client/discover", json={"xid": "0x1"}).status_code, 400)
        self.assertEqual(
            client.post("/api/client/discover", json={"port": "Q", "xid": "0x1"}).status_code, 400
        )

    def test_lab_proxy_reports_peer_errors(self):
        # The fake peers in setUp are unreachable, so /api/lab must still answer.
        body = self.client_app.test_client().get("/api/lab").get_json()
        self.assertTrue(body["ok"])
        self.assertIsNone(body["relay"])
        self.assertEqual(len(body["errors"]), 2)


class LabProxyTests(unittest.TestCase):
    def test_proxy_roundtrip(self):
        server, relay, client = build_components((28281, 28282, 28280))
        server.start()
        relay.start()
        client.start()
        try:
            from werkzeug.serving import make_server

            relay_server = make_server("127.0.0.1", 28282, web.create_app(relay, "relay", "r", {}))
            server_server = make_server("127.0.0.1", 28281, web.create_app(server, "server", "s", {}))
            import threading

            relay_thread = threading.Thread(target=relay_server.serve_forever, daemon=True)
            server_thread = threading.Thread(target=server_server.serve_forever, daemon=True)
            relay_thread.start()
            server_thread.start()
            app = web.create_app(
                client,
                "client",
                "c",
                {"relay": "http://127.0.0.1:28282", "server": "http://127.0.0.1:28281"},
            )
            test_client = app.test_client()
            self.assertTrue(test_client.post("/api/relay/bind", json={"port": "A", "vlan": 20}).get_json()["ok"])
            self.assertEqual(relay.state()["bindings"]["A"]["vlan"], 20)
            self.assertTrue(test_client.post("/api/server/delay", json={"seconds": 1}).get_json()["ok"])
            self.assertEqual(server.delay.state()["one_shot"], 1)
            self.assertTrue(
                test_client.post("/api/server/sendfail", json={"times": 1}).get_json()["ok"]
            )
            self.assertEqual(server.sendfail.state()["remaining"], 1)
            self.assertTrue(test_client.post("/api/server/sendfail/clear", json={}).get_json()["ok"])
            self.assertEqual(server.sendfail.state()["remaining"], 0)
            lab = test_client.get("/api/lab").get_json()
            self.assertEqual(lab["errors"], [])
            self.assertEqual(lab["relay"]["bindings"]["A"]["vlan"], 20)
            self.assertEqual(server.state()["role"], "server")
            relay_server.shutdown()
            server_server.shutdown()
        finally:
            client.stop()
            relay.stop()
            server.stop()


if __name__ == "__main__":
    unittest.main()
