"""Unit tests for Option 82 encode/decode helpers."""

from __future__ import annotations

import unittest

from dhcpy import option82


class Option82Tests(unittest.TestCase):
    def test_roundtrip(self):
        payload = option82.encode("A", 10, "A-000001")
        info = option82.decode(payload)
        self.assertEqual(info["port"], "A")
        self.assertEqual(info["vlan"], 10)
        self.assertEqual(info["binding"], "A-000001")
        self.assertEqual(info["remote_id"], option82.REMOTE_ID)
        self.assertEqual([c for c, _ in info["suboptions"]], [1, 2])

    def test_matches_binding(self):
        payload = option82.encode("B", 20, "B-000007")
        self.assertTrue(option82.matches_binding(payload, "B", 20, "B-000007"))
        self.assertFalse(option82.matches_binding(payload, "B", 20, "B-000006"))
        self.assertFalse(option82.matches_binding(payload, "B", 10, "B-000007"))
        self.assertFalse(option82.matches_binding(payload, "A", 20, "B-000007"))

    def test_unknown_suboptions_are_kept(self):
        payload = bytes([1, 4]) + b"abcd" + bytes([99, 2]) + b"zz" + bytes([2, 1]) + b"r"
        info = option82.decode(payload)
        self.assertEqual(info["port"], None)
        self.assertEqual(info["remote_id"], b"r")
        self.assertIn((99, b"zz"), info["suboptions"])

    def test_truncated_payload_rejected(self):
        with self.assertRaises(option82.Option82Error):
            option82.decode(bytes([1, 10]) + b"short")
        with self.assertRaises(option82.Option82Error):
            option82.decode(bytes([1]))

    def test_oversize_payload_rejected(self):
        with self.assertRaises(option82.Option82Error):
            option82.encode("A", 10, "x" * 300)

    def test_empty_port_rejected(self):
        with self.assertRaises(option82.Option82Error):
            option82.encode("", 10, "A-000001")


if __name__ == "__main__":
    unittest.main()
