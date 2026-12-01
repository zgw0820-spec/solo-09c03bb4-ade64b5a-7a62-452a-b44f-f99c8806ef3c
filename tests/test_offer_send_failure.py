"""Offer send-failure handling: lease release vs. retention.

A UDP sendto() error after an allocation must not strand the address on the
client's MAC forever.  The lease is only released when the *first* Offer for
that allocation could not be sent and no other Offer is waiting on a timer or
being sent; otherwise the address stays owned.  Failures are injected with
the server's SendFailController (the same hook the /api/sendfail API arms).
"""

from __future__ import annotations

import socket
import time
import unittest

from scapy.layers.dhcp import BOOTP

from dhcpy import option82, packets
from dhcpy.config import Endpoint, Pool, ServerConfig
from dhcpy.server import DhcpServer, LeaseManager

MAC1 = "02:00:00:00:00:01"
MAC2 = "02:00:00:00:00:02"
GIADDR = "127.0.2.1"
SERVER_IP = "127.0.1.2"


def wait_for(predicate, timeout=5.0, interval=0.01):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return predicate()


def one_address_pool(size=1, start="10.10.10.100"):
    last = 100 + size - 1
    return {
        10: Pool(
            vlan=10,
            cidr="10.10.10.0/24",
            pool_start=start,
            pool_end=f"10.10.10.{last}",
            router="10.10.10.1",
            domain="vlan10.lab",
        )
    }


def relayed_discover(xid, mac, vlan=10, binding="A-000001"):
    """A Discover as the relay would forward it: giaddr set, Option 82 added."""
    raw = packets.build_discover(xid, packets.mac_to_bytes(mac), "synthetic", relay_requested=False)
    pkt = BOOTP(raw)
    return packets.rebuild_relayed(pkt, GIADDR, GIADDR, option82.encode("A", vlan, binding))


class LeaseManagerTests(unittest.TestCase):
    """Pure lock-step logic, no sockets."""

    def setUp(self):
        self.manager = LeaseManager(one_address_pool(size=1))

    def test_first_send_failure_releases_address(self):
        lease = self.manager.allocate(10, MAC1, 0x11111111, "A-000001")
        self.assertIsNotNone(lease)
        self.assertEqual(lease.offers_pending, 1)
        self.assertTrue(self.manager.offer_finished(lease, success=False))
        self.assertEqual(self.manager.snapshot(), {10: []})
        # The freed address is immediately available to the next Discover.
        second = self.manager.allocate(10, MAC2, 0x22222222, "A-000001")
        self.assertIsNotNone(second)
        self.assertEqual(second.ip, lease.ip)

    def test_failure_after_successful_offer_keeps_lease(self):
        lease = self.manager.allocate(10, MAC1, 0x1, "A-000001")
        self.assertFalse(self.manager.offer_finished(lease, success=True))
        # A later retransmission fails: the address stays owned.
        self.assertFalse(self.manager.offer_finished(lease, success=False))
        snapshot = self.manager.snapshot()
        self.assertEqual([l["ip"] for l in snapshot[10]], [lease.ip])
        self.assertEqual(snapshot[10][0]["offers_sent"], 1)

    def test_failure_while_other_offer_pending_keeps_lease(self):
        lease = self.manager.allocate(10, MAC1, 0x1, "A-000001")
        again = self.manager.allocate(10, MAC1, 0x2, "A-000001")
        self.assertIs(again, lease)
        self.assertEqual(lease.offers_pending, 2)
        # First Offer fails while the second is still waiting: keep.
        self.assertFalse(self.manager.offer_finished(lease, success=False))
        self.assertEqual(len(self.manager.snapshot()[10]), 1)
        # Last pending Offer fails too: now release.
        self.assertTrue(self.manager.offer_finished(lease, success=False))
        self.assertEqual(self.manager.snapshot(), {10: []})

    def test_stale_lease_object_cannot_release_new_allocation(self):
        lease = self.manager.allocate(10, MAC1, 0x1, "A-000001")
        self.assertTrue(self.manager.release(10, MAC1))
        replacement = self.manager.allocate(10, MAC1, 0x2, "A-000001")
        self.assertIsNot(replacement, lease)
        # A late failure from the old allocation must not free the new lease.
        self.assertFalse(self.manager.offer_finished(lease, success=False))
        self.assertEqual(len(self.manager.snapshot()[10]), 1)

    def test_unknown_vlan_allocates_nothing(self):
        self.assertIsNone(self.manager.allocate(99, MAC1, 0x1, None))


class SendFailureEndToEndTests(unittest.TestCase):
    """Real UDP sockets: the exact single-free-address scenario."""

    _next_port = 52000 + (int(time.time() * 1000) % 500) * 4

    @classmethod
    def allocate_port(cls) -> int:
        cls._next_port += 1
        return cls._next_port

    def make_server(self, pool_size=1) -> DhcpServer:
        server = DhcpServer(
            ServerConfig(
                bind=Endpoint(SERVER_IP, self.allocate_port()),
                server_id=SERVER_IP,
                admin=Endpoint("127.0.0.1", 0),
                relay_port=self.allocate_port(),  # nothing needs to listen there
                pools=one_address_pool(size=pool_size),
            )
        )
        server.start()
        self.addCleanup(server.stop)
        return server

    def discover(self, server, xid, mac):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.sendto(relayed_discover(xid, mac), (SERVER_IP, server.config.bind.port))
        finally:
            sock.close()

    def leases(self, server):
        return server.state()["leases"][10]

    def stats(self, server):
        return server.state()["stats"]

    def test_single_free_address_released_after_first_offer_send_failure(self):
        server = self.make_server(pool_size=1)
        server.sendfail.arm(1)
        self.discover(server, 0xFA110001, MAC1)
        self.assertTrue(wait_for(lambda: self.stats(server)["send_failed"] == 1, 3))
        # The failed first Offer freed the address instead of stranding it.
        self.assertEqual(self.stats(server)["released_after_send_failure"], 1)
        self.assertEqual(self.leases(server), [])

        self.discover(server, 0xFA110002, MAC2)
        self.assertTrue(wait_for(lambda: self.stats(server)["offered"] == 1, 3))
        leases = self.leases(server)
        self.assertEqual(len(leases), 1)
        self.assertEqual(leases[0]["mac"], MAC2)
        self.assertEqual(leases[0]["ip"], "10.10.10.100")
        self.assertEqual(leases[0]["offers_sent"], 1)

    def test_zero_delay_rediscover_answered_while_offer_pending(self):
        server = self.make_server(pool_size=1)
        server.delay.arm(0.6)  # one-shot: only the first Discover is delayed
        self.discover(server, 0xFA220001, MAC1)
        self.assertTrue(wait_for(lambda: self.stats(server)["received"] == 1, 3))
        # Same MAC, same VLAN, zero-delay retransmit: answered immediately,
        # even though the first Offer is still waiting on its timer.
        self.discover(server, 0xFA220002, MAC1)
        self.assertTrue(wait_for(lambda: self.stats(server)["offered"] == 1, 3))
        offers = server.state()["offers"]
        self.assertEqual(offers[0]["xid"], "0xfa220002")
        self.assertEqual(offers[0]["yiaddr"], "10.10.10.100")
        # The delayed first Offer still goes out afterwards, for the same lease.
        self.assertTrue(wait_for(lambda: self.stats(server)["offered"] == 2, 3))
        self.assertEqual({o["yiaddr"] for o in server.state()["offers"]}, {"10.10.10.100"})
        leases = self.leases(server)
        self.assertEqual(len(leases), 1)
        self.assertEqual(leases[0]["offers_sent"], 2)

    def test_late_offer_failure_after_successful_rediscover_keeps_lease(self):
        server = self.make_server(pool_size=1)
        server.delay.arm(0.5)  # one-shot
        self.discover(server, 0xFA330001, MAC1)
        self.assertTrue(wait_for(lambda: self.stats(server)["received"] == 1, 3))
        self.discover(server, 0xFA330002, MAC1)  # zero-delay, sent at once
        self.assertTrue(wait_for(lambda: self.stats(server)["offered"] == 1, 3))
        # The late (delayed) Offer now fails: an Offer already went out for
        # this allocation, so the address must stay owned.
        server.sendfail.arm(1)
        self.assertTrue(wait_for(lambda: self.stats(server)["send_failed"] == 1, 3))
        self.assertEqual(self.stats(server)["released_after_send_failure"], 0)
        leases = self.leases(server)
        self.assertEqual(len(leases), 1)
        self.assertEqual(leases[0]["mac"], MAC1)

    def test_other_free_addresses_allocated_while_offer_pending(self):
        server = self.make_server(pool_size=2)
        server.delay.arm(0.6)  # one-shot
        self.discover(server, 0xFA440001, MAC1)
        self.assertTrue(wait_for(lambda: self.stats(server)["received"] == 1, 3))
        # A different MAC is served from the remaining free address at once.
        self.discover(server, 0xFA440002, MAC2)
        self.assertTrue(wait_for(lambda: self.stats(server)["offered"] == 1, 3))
        offer = server.state()["offers"][0]
        self.assertEqual(offer["xid"], "0xfa440002")
        self.assertEqual(offer["yiaddr"], "10.10.10.101")
        self.assertTrue(wait_for(lambda: self.stats(server)["offered"] == 2, 3))
        self.assertEqual(len(self.leases(server)), 2)

    def test_two_pending_offers_both_fail_then_address_is_released(self):
        server = self.make_server(pool_size=1)
        server.delay.arm(0.4)  # one-shot: delays the first Discover's Offer
        self.discover(server, 0xFA550001, MAC1)
        self.assertTrue(wait_for(lambda: self.stats(server)["received"] == 1, 3))
        server.delay.arm(0.9)  # one-shot: the retransmit waits a bit longer
        self.discover(server, 0xFA550002, MAC1)
        self.assertTrue(wait_for(lambda: self.stats(server)["received"] == 2, 3))
        server.sendfail.arm(2)
        # First failure: the second Offer is still pending, so nothing is freed.
        self.assertTrue(wait_for(lambda: self.stats(server)["send_failed"] == 1, 3))
        self.assertEqual(self.stats(server)["released_after_send_failure"], 0)
        self.assertEqual(len(self.leases(server)), 1)
        # Second failure: nothing pending and nothing ever sent -> release.
        self.assertTrue(wait_for(lambda: self.stats(server)["send_failed"] == 2, 3))
        self.assertEqual(self.stats(server)["released_after_send_failure"], 1)
        self.assertEqual(self.leases(server), [])
        # The next Discover (any MAC) can use the address again.
        self.discover(server, 0xFA550003, MAC2)
        self.assertTrue(wait_for(lambda: self.stats(server)["offered"] == 1, 3))
        self.assertEqual(self.leases(server)[0]["ip"], "10.10.10.100")


if __name__ == "__main__":
    unittest.main()
