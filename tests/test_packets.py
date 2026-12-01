"""Tests for packet crafting/parsing (Scapy round-trips)."""

from __future__ import annotations

import unittest

from dhcpy import option82, packets

MAC = bytes.fromhex("020000aabbcc")


class PacketTests(unittest.TestCase):
    def test_discover_roundtrip(self):
        raw = packets.build_discover(0x12345678, MAC, "pxe-clone", marker=0x00000042)
        parsed = packets.parse_bytes(raw)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed.message_type, 1)
        self.assertEqual(parsed.xid, 0x12345678)
        self.assertEqual(parsed.client_mac, "02:00:00:aa:bb:cc")
        self.assertEqual(parsed.option(224), b"\x00\x00\x00B")
        self.assertEqual(bytes(parsed.option("relay_agent_information")), b"")

    def test_relay_replaces_client_supplied_option82(self):
        raw = packets.build_discover(1, MAC, "x", relay_requested=False)
        parsed = packets.parse_bytes(raw)
        # Client spoofs an Option 82.
        parsed.dhcp.options = [
            o for o in parsed.dhcp.options if o != "end" and not (isinstance(o, tuple) and o[0] == 82)
        ] + [(82, b"\x01\x03bad"), "end"]
        spoofed = packets.parse_bytes(bytes(parsed.packet))
        hops_before = spoofed.bootp.hops
        good = option82.encode("A", 10, "A-000001")
        relayed = packets.rebuild_relayed(spoofed.packet, "10.255.255.1", "10.255.255.1", good)
        out = packets.parse_bytes(relayed)
        self.assertEqual(out.relay_info, good)
        self.assertEqual(out.giaddr, "10.255.255.1")
        self.assertEqual(out.bootp.hops, hops_before + 1)

    def test_strip_option82(self):
        raw = packets.build_discover(2, MAC, "x")
        parsed = packets.parse_bytes(raw)
        relayed = packets.rebuild_relayed(
            parsed.packet, "10.255.255.1", "10.255.255.1", option82.encode("A", 10, "A-1")
        )
        pkt = packets.parse_bytes(relayed)
        self.assertIsNotNone(pkt.relay_info)
        stripped = packets.strip_option82_and_forward(pkt.packet)
        out = packets.parse_bytes(stripped)
        self.assertIsNone(out.relay_info)
        self.assertEqual(out.xid, 2)
        # Other options survive the strip.
        self.assertEqual(out.option("hostname"), b"x")

    def test_offer_echoes_option82(self):
        raw = packets.build_discover(3, MAC, "x")
        discover = packets.parse_bytes(raw)
        info = option82.encode("B", 20, "B-000002")
        pool = __import__("dhcpy.config", fromlist=["default_pools"]).default_pools()[20]
        offer = packets.build_offer(discover, "10.255.255.2", "10.20.20.100", pool, info)
        parsed = packets.parse_bytes(offer)
        self.assertEqual(parsed.message_type, 2)
        self.assertEqual(parsed.relay_info, info)
        self.assertEqual(parsed.bootp.yiaddr, "10.20.20.100")
        self.assertEqual(parsed.option("domain"), b"vlan20.lab")

    def test_mac_helpers(self):
        self.assertEqual(packets.normalize_mac("02-00-00-AA-BB-CC"), "02:00:00:aa:bb:cc")
        with self.assertRaises(ValueError):
            packets.mac_to_bytes("nope")


if __name__ == "__main__":
    unittest.main()
