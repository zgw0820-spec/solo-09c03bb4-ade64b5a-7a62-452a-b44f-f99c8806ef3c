"""Static checks for the Docker Compose topology.

Docker is not required: the compose file is parsed and its environment blocks
are fed through the same config classes the containers use, so address/pool
mistakes are caught by ``make test``.
"""

from __future__ import annotations

import os
import unittest
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover - PyYAML is only needed for this test
    yaml = None

from dhcpy.config import ClientConfig, RelayConfig, ServerConfig

COMPOSE = Path(__file__).resolve().parent.parent / "docker-compose.yml"
REPO = COMPOSE.parent


def load_compose():
    with COMPOSE.open(encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def with_env(env: dict, fn):
    saved = dict(os.environ)
    try:
        os.environ.clear()
        os.environ.update({k: str(v) for k, v in env.items()})
        return fn()
    finally:
        os.environ.clear()
        os.environ.update(saved)


@unittest.skipIf(yaml is None, "PyYAML not installed")
class ComposeTests(unittest.TestCase):
    def setUp(self):
        self.compose = load_compose()

    def test_three_roles_present(self):
        services = self.compose["services"]
        self.assertEqual(set(services), {"server", "relay", "client"})
        for name, svc in services.items():
            self.assertEqual(svc["environment"]["ROLE"], name)

    def test_networks_cover_isolation(self):
        networks = self.compose["networks"]
        self.assertEqual(set(networks), {"srvnet", "vlana", "vlanb"})
        # Server must not be attached to the access VLANs, client not to the
        # relay-facing network only.
        self.assertEqual(list(self.compose["services"]["server"]["networks"]), ["srvnet"])
        self.assertEqual(
            set(self.compose["services"]["relay"]["networks"]), {"srvnet", "vlana", "vlanb"}
        )
        self.assertEqual(
            set(self.compose["services"]["client"]["networks"]), {"srvnet", "vlana", "vlanb"}
        )

    def test_relay_uses_single_shared_giaddr(self):
        relay_env = self.compose["services"]["relay"]["environment"]
        relay = with_env(relay_env, RelayConfig.from_env)
        self.assertEqual(relay.giaddr_value, "172.30.0.3")
        self.assertEqual({p.bind.host for p in relay.access_ports}, {"172.31.10.2", "172.31.20.2"})
        # Exactly one address is advertised to the server, shared by both ports.
        self.assertEqual(relay.giaddr.host, "172.30.0.3")

    def test_server_pools_cover_relay_vlans(self):
        server = with_env(self.compose["services"]["server"]["environment"], ServerConfig.from_env)
        relay = with_env(self.compose["services"]["relay"]["environment"], RelayConfig.from_env)
        self.assertEqual(set(server.pools), set(relay.allowed_vlans()))

    def test_relay_server_reachability(self):
        server = with_env(self.compose["services"]["server"]["environment"], ServerConfig.from_env)
        relay = with_env(self.compose["services"]["relay"]["environment"], RelayConfig.from_env)
        self.assertEqual(relay.server.host, server.bind.host)
        self.assertTrue(server.accepts_relay(relay.giaddr_value))
        self.assertTrue(relay.accepts_server(server.bind.host))

    def test_client_ports_point_at_access_ports(self):
        client = with_env(self.compose["services"]["client"]["environment"], ClientConfig.from_env)
        relay = with_env(self.compose["services"]["relay"]["environment"], RelayConfig.from_env)
        relay_binds = {p.name: p.bind for p in relay.access_ports}
        for port in client.ports:
            self.assertEqual(port.relay.as_tuple(), relay_binds[port.name].as_tuple())
            self.assertNotEqual(port.bind.host, relay_binds[port.name].host)
        self.assertEqual({p.initial_vlan for p in client.ports}, {10, 20})
        # Both client ports share the cloned MAC.
        self.assertEqual(client.mac, "02:00:00:aa:bb:cc")

    def test_admin_urls_match_published_ports(self):
        client_env = self.compose["services"]["client"]["environment"]
        self.assertTrue(client_env["RELAY_ADMIN_URL"].endswith(":8082"))
        self.assertTrue(client_env["SERVER_ADMIN_URL"].endswith(":8081"))
        self.assertEqual(self.compose["services"]["client"]["ports"], ["8080:8080"])
        self.assertEqual(self.compose["services"]["relay"]["ports"], ["8082:8082"])
        self.assertEqual(self.compose["services"]["server"]["ports"], ["8081:8081"])

    def test_image_files_exist(self):
        for path in ("Dockerfile", "docker/entrypoint.sh", "requirements.txt"):
            self.assertTrue((REPO / path).is_file(), path)
        dockerfile = (REPO / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("COPY dhcpy ./dhcpy", dockerfile)
        self.assertIn("67/udp", dockerfile)


if __name__ == "__main__":
    unittest.main()
