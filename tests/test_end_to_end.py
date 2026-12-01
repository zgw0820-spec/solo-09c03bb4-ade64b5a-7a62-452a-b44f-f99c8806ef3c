"""End-to-end tests: real UDP sockets on loopback, all three roles wired up."""

from __future__ import annotations

import socket
import time
import unittest

from dhcpy import packets
from dhcpy.client import ClientCore
from dhcpy.config import (
    AccessPortConfig,
    ClientConfig,
    ClientPortConfig,
    Endpoint,
    RelayConfig,
    ServerConfig,
    default_pools,
)
from dhcpy.relay import RelayCore
from dhcpy.server import DhcpServer

MAC = "02:00:00:aa:bb:cc"


def wait_for(predicate, timeout=5.0, interval=0.01):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return predicate()


class EndToEndTests(unittest.TestCase):
    """Each test class instance gets fresh sockets on unique high ports."""

    _next_port = 31000 + (int(time.time() * 1000) % 900) * 10

    @classmethod
    def allocate_port(cls) -> int:
        cls._next_port += 1
        return cls._next_port

    def setUp(self):
        srv = self.allocate_port()
        relay_gi = self.allocate_port()
        relay_a = self.allocate_port()
        relay_b = self.allocate_port()
        client_a = self.allocate_port()
        client_b = self.allocate_port()
        self.server = DhcpServer(
            ServerConfig(
                bind=Endpoint("127.0.1.2", srv),
                server_id="127.0.1.2",
                admin=Endpoint("127.0.0.1", 0),
                relay_port=relay_gi,
                pools=default_pools(),
            )
        )
        self.relay = RelayCore(
            RelayConfig(
                giaddr=Endpoint("127.0.2.1", relay_gi),
                giaddr_value="127.0.2.1",
                server=Endpoint("127.0.1.2", srv),
                access_ports=[
                    AccessPortConfig("A", Endpoint("127.0.2.11", relay_a), 10),
                    AccessPortConfig("B", Endpoint("127.0.2.12", relay_b), 20),
                ],
                admin=Endpoint("127.0.0.1", 0),
            )
        )
        self.client = ClientCore(
            ClientConfig(
                mac=MAC,
                hostname="pxe-clone",
                ports=[
                    ClientPortConfig("A", Endpoint("127.0.3.11", client_a), Endpoint("127.0.2.11", relay_a), 10),
                    ClientPortConfig("B", Endpoint("127.0.3.12", client_b), Endpoint("127.0.2.12", relay_b), 20),
                ],
                web=Endpoint("127.0.0.1", 0),
            )
        )
        self.server.start()
        self.relay.start()
        self.client.start()

    def tearDown(self):
        self.client.stop()
        self.relay.stop()
        self.server.stop()

    def offers(self, port):
        return list(self.client.get_port(port).offers)

    def test_concurrent_same_mac_and_xid(self):
        self.client.concurrent_discover(0x5EED0001)
        self.assertTrue(wait_for(lambda: self.offers("A") and self.offers("B"), 5))
        a, b = self.offers("A")[0], self.offers("B")[0]
        self.assertEqual(a["xid"], b["xid"])
        self.assertEqual(a["xid"], "0x5eed0001")
        self.assertEqual(a["domain"], "vlan10.lab")
        self.assertEqual(b["domain"], "vlan20.lab")
        self.assertTrue(a["yiaddr"].startswith("10.10.10."))
        self.assertTrue(b["yiaddr"].startswith("10.20.20."))
        self.assertFalse(a["has_option82"])
        self.assertFalse(b["has_option82"])
        self.assertEqual(self.client.state()["stats"]["stray_offers"], 0)

    def test_offers_carry_echoed_option82_at_relay(self):
        self.client.concurrent_discover(0x5EED0002)
        self.assertTrue(wait_for(lambda: self.offers("A") and self.offers("B"), 5))
        forwarded = self.relay.state()["forwarded"]
        self.assertEqual(len(forwarded), 2)
        by_port = {entry["port"]: entry for entry in forwarded}
        self.assertEqual(by_port["A"]["vlan"], 10)
        self.assertEqual(by_port["B"]["vlan"], 20)
        self.assertEqual(by_port["A"]["binding"], "A-000001")
        self.assertEqual(by_port["B"]["binding"], "B-000001")

    def test_stale_offer_dropped_after_rebind_and_switch_back(self):
        self.server.delay.arm(1.0)
        self.client.send_discover("A", 0x5EED0003)
        self.assertTrue(
            wait_for(lambda: any(p["xid"] == "0x5eed0003" for p in self.relay.state()["pending"]), 2)
        )
        self.relay.bind_port("A", 20)
        time.sleep(0.2)
        self.relay.bind_port("A", 10)
        self.assertFalse(wait_for(lambda: self.offers("A"), 2.0, interval=0.05))
        state = self.relay.state()
        self.assertEqual(state["stats"]["drop_stale_binding"], 1)
        dropped = [d for d in state["dropped"] if d.get("xid") == "0x5eed0003"]
        self.assertEqual(len(dropped), 1)
        self.assertEqual(dropped[0]["offer_binding"], "A-000001")
        self.assertEqual(dropped[0]["current_binding"], "A-000003")
        self.assertEqual(dropped[0]["offer_vlan"], 10)
        self.assertEqual(dropped[0]["current_vlan"], 10)

    def test_next_discover_after_rebind_is_answered(self):
        self.relay.bind_port("A", 20)
        self.client.send_discover("A", 0x5EED0004)
        self.assertTrue(wait_for(lambda: self.offers("A"), 5))
        offer = self.offers("A")[0]
        self.assertEqual(offer["domain"], "vlan20.lab")
        # And back to VLAN 10 gives the VLAN 10 pool again.
        self.relay.bind_port("A", 10)
        self.client.get_port("A").offers.clear()
        self.client.send_discover("A", 0x5EED0005)
        self.assertTrue(wait_for(lambda: self.offers("A"), 5))
        self.assertEqual(self.offers("A")[0]["domain"], "vlan10.lab")

    def test_direct_discover_without_option82_is_dropped(self):
        before = self.server.state()["stats"]["no_option82"]
        raw = packets.build_discover(0x5EED0006, packets.mac_to_bytes(MAC), "direct", relay_requested=False)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.sendto(raw, ("127.0.1.2", self.server.config.bind.port))
        finally:
            sock.close()
        self.assertTrue(wait_for(lambda: self.server.state()["stats"]["no_option82"] > before, 3))

    def test_direct_client_cannot_spoof_option82(self):
        """A client injecting Option 82 with giaddr=0 must not pick a pool."""
        before = self.server.state()["stats"]["untrusted_option82"]
        raw = packets.build_discover(0x5EED0008, packets.mac_to_bytes(MAC), "spoof", relay_requested=False)
        parsed = packets.parse_bytes(raw)
        parsed.dhcp.options = [
            o for o in parsed.dhcp.options if o != "end" and not (isinstance(o, tuple) and o[0] == 82)
        ] + [(82, __import__("dhcpy.option82", fromlist=["option82"]).encode("A", 20, "A-999999")), "end"]
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.sendto(bytes(parsed.packet), ("127.0.1.2", self.server.config.bind.port))
        finally:
            sock.close()
        self.assertTrue(
            wait_for(lambda: self.server.state()["stats"]["untrusted_option82"] > before, 3)
        )
        self.assertEqual(self.server.state()["offers"], [])

    def test_rebind_rejects_unknown_vlan_and_port(self):
        with self.assertRaises(ValueError):
            self.relay.bind_port("A", 30)
        with self.assertRaises(KeyError):
            self.relay.bind_port("Z", 10)
        # Rejected changes must not have consumed a generation.
        self.assertEqual(self.relay.state()["bindings"]["A"]["generation"], 1)

    def test_malformed_offer_is_dropped(self):
        self.client.send_discover("A", 0x5EED0007)
        self.assertTrue(wait_for(lambda: self.offers("A"), 5))
        before = self.relay.state()["stats"]["drop_bad_offer"]
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.sendto(b"garbage", ("127.0.2.1", self.relay.config.giaddr.port))
        finally:
            sock.close()
        self.assertTrue(wait_for(lambda: self.relay.state()["stats"]["drop_bad_offer"] > before, 3))


if __name__ == "__main__":
    unittest.main()
