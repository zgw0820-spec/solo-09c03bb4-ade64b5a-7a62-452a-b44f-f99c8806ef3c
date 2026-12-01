"""Host-side self-test for the DHCP relay lab (no Docker required)."""

from __future__ import annotations

import argparse
import json
import os
import socket
import sys
import time

from scapy.layers.dhcp import BOOTP

from . import option82, packets
from .config import Endpoint, Pool, ServerConfig
from .labnet import RELAY_IP, SERVER_IP, SERVER_PORT, build_components
from .server import DhcpServer

XID_A = 0xC0FFEE01
XID_DELAY = 0xC0FFEE02
XID_RESEND = 0xC0FFEE03
XID_VLAN20 = 0xC0FFEE04
XID_INTER_PENDING = 0xC0FFEE11
XID_INTER_FAST = 0xC0FFEE12
XID_FAIL_KEPT = 0xC0FFEE13
XID_AFTER_FAIL = 0xC0FFEE14
DELAY_SECONDS = 2.0
ROUNDS = 20

TINY_SERVER_IP = "127.0.1.9"
TINY_SERVER_PORT = 20090
TINY_RELAY_PORT = 20091  # nothing listens here; the tiny server's Offers go nowhere
MAC_PXE1 = "02:00:00:00:00:01"
MAC_PXE2 = "02:00:00:00:00:02"
MAC_OTHER = "02:00:00:00:00:09"


def wait_for(predicate, timeout=5.0, interval=0.01):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return predicate()


def relayed_discover(xid, mac, vlan=10, binding="A-000001"):
    """A Discover as the relay would forward it: giaddr set, Option 82 added."""
    raw = packets.build_discover(xid, packets.mac_to_bytes(mac), "synthetic", relay_requested=False)
    pkt = BOOTP(raw)
    return packets.rebuild_relayed(pkt, RELAY_IP, RELAY_IP, option82.encode("A", vlan, binding))


def send_raw(payload, host, port):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.sendto(payload, (host, port))
    finally:
        sock.close()


class Checks:
    def __init__(self):
        self.results = []

    def add(self, name, passed, detail):
        self.results.append({"check": name, "pass": bool(passed), "detail": detail})
        print(f"[{'PASS' if passed else 'FAIL'}] {name}: {detail}", flush=True)
        return passed


def offers_on(client, port):
    return list(client.get_port(port).offers)


def run(json_out: str | None = None) -> int:
    server, relay, client = build_components()
    checks = Checks()
    server.start()
    relay.start()
    client.start()
    try:
        checks.add(
            "R0 shared relay address",
            relay.config.giaddr_value == "127.0.2.1"
            and len(relay.config.access_ports) == 2,
            "ports A (VLAN 10) and B (VLAN 20) both relay through the single giaddr "
            f"{relay.config.giaddr_value}",
        )

        # --- C1/C2: concurrent Discover with same MAC + same xid -------------
        xid = XID_A
        t0 = time.time()
        sweep = client.concurrent_discover(xid)
        got_a = wait_for(lambda: offers_on(client, "A"), 5)
        got_b = wait_for(lambda: offers_on(client, "B"), 5)
        elapsed = time.time() - t0
        a_offer = offers_on(client, "A")[0] if got_a else None
        b_offer = offers_on(client, "B")[0] if got_b else None
        checks.add(
            "C1 concurrent Discover, identical MAC + xid",
            got_a and got_b
            and a_offer["xid"] == b_offer["xid"] == f"0x{xid:08x}"
            and a_offer["mac"] == b_offer["mac"] == "02:00:00:aa:bb:cc",
            f"2 Discovers fired {sweep['spread_ms']:.1f} ms apart from one barrier, "
            f"both Offers back in {elapsed * 1000:.0f} ms "
            f"(A={a_offer and a_offer['yiaddr']}, B={b_offer and b_offer['yiaddr']})",
        )
        checks.add(
            "C2 Offer pool selected from Option 82 VLAN",
            a_offer and b_offer
            and a_offer["domain"] == "vlan10.lab"
            and b_offer["domain"] == "vlan20.lab"
            and a_offer["yiaddr"].startswith("10.10.10.")
            and b_offer["yiaddr"].startswith("10.20.20."),
            f"A -> {a_offer and a_offer['yiaddr']} ({a_offer and a_offer['domain']}), "
            f"B -> {b_offer and b_offer['yiaddr']} ({b_offer and b_offer['domain']})",
        )
        checks.add(
            "C3 relay strips Option 82 before forwarding",
            a_offer and b_offer and not a_offer["has_option82"] and not b_offer["has_option82"],
            "Option 82 present at client: "
            f"A={a_offer and a_offer['has_option82']}, B={b_offer and b_offer['has_option82']}",
        )
        echoed = [
            o for o in server.state()["offers"] if o["xid"] == f"0x{xid:08x}"
        ]
        checks.add(
            "C4 server echoes Option 82 in Offer",
            len(echoed) == 2
            and {o["binding"] for o in echoed} == {"A-000001", "B-000001"},
            "server Offer log: "
            + ", ".join(f"binding {o['binding']} -> {o['yiaddr']}" for o in echoed),
        )

        # --- C5: repeated concurrent rounds keep every Offer on its port -----
        client.get_port("A").offers.clear()
        client.get_port("B").offers.clear()
        misrouted = 0
        rounds_ok = 0
        for index in range(ROUNDS):
            round_xid = 0x1000 + index
            client.concurrent_discover(round_xid)
            wait_for(
                lambda: len(offers_on(client, "A")) > index and len(offers_on(client, "B")) > index,
                5,
            )
            a_list = offers_on(client, "A")
            b_list = offers_on(client, "B")
            if len(a_list) > index and len(b_list) > index:
                a_item, b_item = a_list[index], b_list[index]
                if a_item["domain"] == "vlan10.lab" and b_item["domain"] == "vlan20.lab":
                    rounds_ok += 1
                else:
                    misrouted += 1
        checks.add(
            f"C5 {ROUNDS} concurrent rounds stay on their access port",
            rounds_ok == ROUNDS,
            f"{rounds_ok}/{ROUNDS} rounds correct, {misrouted} misrouted, "
            f"{client.state()['stats']['stray_offers']} stray Offers at the client",
        )

        # --- C6: delayed Offer, re-bind 10 -> 20 -> 10 -----------------------
        client.get_port("A").offers.clear()
        drop_before = relay.state()["stats"]["drop_stale_binding"]
        fwd_before = relay.state()["stats"]["offer_forwarded"]
        server.delay.arm(DELAY_SECONDS)
        client.send_discover("A", XID_DELAY)
        wait_for(
            lambda: any(p["xid"] == f"0x{XID_DELAY:08x}" for p in relay.state()["pending"]),
            2,
        )
        relay.bind_port("A", 20)
        time.sleep(0.4)
        relay.bind_port("A", 10)
        time.sleep(DELAY_SECONDS + 0.8)
        st = relay.state()
        new_drops = st["stats"]["drop_stale_binding"] - drop_before
        new_fwd = st["stats"]["offer_forwarded"] - fwd_before
        late_offer_seen = any(o["xid"] == f"0x{XID_DELAY:08x}" for o in offers_on(client, "A"))
        stale_entries = [d for d in st["dropped"] if d.get("xid") == f"0x{XID_DELAY:08x}"]
        detail = (
            f"stale drops +{new_drops}, non-stale forwarded +{new_fwd}, "
            f"client received late Offer={late_offer_seen}"
        )
        if stale_entries:
            entry = stale_entries[0]
            detail += (
                f"; Offer carried binding {entry.get('offer_binding')} (VLAN {entry.get('offer_vlan')}) "
                f"but port A is now on binding {entry.get('current_binding')} "
                f"(VLAN {entry.get('current_vlan')}) - same VLAN as the Offer, still dropped"
            )
        checks.add(
            "C6 late Offer dropped after 10->20->10 re-bind",
            new_drops == 1 and new_fwd == 0 and not late_offer_seen,
            detail,
        )

        # --- C7: a fresh Discover on the *current* binding is served ---------
        client.get_port("A").offers.clear()
        server.delay.clear()
        client.send_discover("A", XID_RESEND)
        wait_for(lambda: offers_on(client, "A"), 5)
        fresh = offers_on(client, "A")[0] if offers_on(client, "A") else None
        checks.add(
            "C7 fresh Discover on re-bound port A is answered",
            fresh is not None
            and fresh["xid"] == f"0x{XID_RESEND:08x}"
            and fresh["domain"] == "vlan10.lab",
            f"port A (binding A-000003, VLAN 10) got {fresh and fresh['yiaddr']} "
            f"/ {fresh and fresh['domain']}",
        )

        # --- C8: re-bind A to VLAN 20, next Discover gets VLAN 20 pool -------
        client.get_port("A").offers.clear()
        relay.bind_port("A", 20)
        client.send_discover("A", XID_VLAN20)
        wait_for(lambda: offers_on(client, "A"), 5)
        fresh20 = offers_on(client, "A")[0] if offers_on(client, "A") else None
        checks.add(
            "C8 re-bind A to VLAN 20 selects the VLAN 20 pool",
            fresh20 is not None
            and fresh20["domain"] == "vlan20.lab"
            and fresh20["yiaddr"].startswith("10.20.20."),
            f"port A (VLAN 20) got {fresh20 and fresh20['yiaddr']} / {fresh20 and fresh20['domain']}",
        )
        relay.bind_port("A", 10)

        # --- C9: server ignores a Discover that has no Option 82 -------------
        no82_before = server.state()["stats"]["no_option82"]
        raw = packets.build_discover(
            xid=0xDEADBEEF, mac=client.mac, hostname="direct", relay_requested=False
        )
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.sendto(raw, (SERVER_IP, SERVER_PORT))
        sock.close()
        wait_for(lambda: server.state()["stats"]["no_option82"] > no82_before, 3)
        checks.add(
            "C9 Discover without Option 82 is ignored by the server",
            server.state()["stats"]["no_option82"] > no82_before,
            f"no_option82 counter {no82_before} -> {server.state()['stats']['no_option82']}",
        )

        # --- C10: the same MAC can hold a lease in both VLANs -----------------
        leases = server.state()["leases"]
        checks.add(
            "C10 same MAC holds one lease per VLAN",
            len(leases.get(10, [])) >= 1 and len(leases.get(20, [])) >= 1,
            "VLAN 10: "
            + ", ".join(f"{l['ip']} ({l['mac']})" for l in leases.get(10, []))
            + " | VLAN 20: "
            + ", ".join(f"{l['ip']} ({l['mac']})" for l in leases.get(20, [])),
        )

        # --- C11: single free address, first Offer send fails -> released ---
        # A dedicated server with a one-address pool replays the exact PXE
        # scenario: the only address must not stay pinned to a MAC whose
        # Offer never left the server.
        tiny = DhcpServer(
            ServerConfig(
                bind=Endpoint(TINY_SERVER_IP, TINY_SERVER_PORT),
                server_id=TINY_SERVER_IP,
                admin=Endpoint("127.0.0.1", 0),
                relay_port=TINY_RELAY_PORT,
                pools={
                    10: Pool(
                        vlan=10,
                        cidr="10.10.10.0/24",
                        pool_start="10.10.10.250",
                        pool_end="10.10.10.250",
                        router="10.10.10.1",
                        domain="vlan10.lab",
                    )
                },
            )
        )
        tiny.start()
        try:
            tiny.sendfail.arm(1)  # controllable sendto() error, next Offer only
            send_raw(relayed_discover(0x1CE00001, MAC_PXE1), TINY_SERVER_IP, TINY_SERVER_PORT)
            wait_for(lambda: tiny.state()["stats"]["send_failed"] == 1, 3)
            st = tiny.state()
            released = (
                st["stats"]["released_after_send_failure"] == 1 and st["leases"][10] == []
            )
            send_raw(relayed_discover(0x1CE00002, MAC_PXE2), TINY_SERVER_IP, TINY_SERVER_PORT)
            wait_for(lambda: tiny.state()["stats"]["offered"] == 1, 3)
            leases10 = tiny.state()["leases"][10]
            checks.add(
                "C11 first-Offer send failure releases the only address",
                released
                and len(leases10) == 1
                and leases10[0]["mac"] == MAC_PXE2
                and leases10[0]["ip"] == "10.10.10.250",
                f"send to PXE1 failed -> lease released (released="
                f"{st['stats']['released_after_send_failure']}, leases after failure: "
                f"{st['leases'][10]}); next Discover from PXE2 got "
                f"{leases10 and leases10[0]['ip']}",
            )
        finally:
            tiny.stop()

        # --- C12: zero-delay retransmit answered while an Offer is pending --
        client.get_port("A").offers.clear()
        server.delay.arm(1.0)  # one-shot: only the first Discover is delayed
        client.send_discover("A", XID_INTER_PENDING)
        wait_for(
            lambda: any(
                p["xid"] == f"0x{XID_INTER_PENDING:08x}" for p in relay.state()["pending"]
            ),
            2,
        )
        # Same MAC, same VLAN, zero-delay retransmit: answered immediately.
        client.send_discover("A", XID_INTER_FAST)
        got_fast = wait_for(
            lambda: any(o["xid"] == f"0x{XID_INTER_FAST:08x}" for o in offers_on(client, "A")),
            3,
        )
        # Other free addresses in the pool are handed out normally meanwhile.
        binding_a = relay.state()["bindings"]["A"]["binding_id"]
        offered_before = server.state()["stats"]["offered"]
        send_raw(relayed_discover(0x1CE00003, MAC_OTHER, binding=binding_a), SERVER_IP, SERVER_PORT)
        got_other = wait_for(lambda: server.state()["stats"]["offered"] > offered_before, 3)
        other_offer = [o for o in server.state()["offers"] if o["xid"] == "0x1ce00003"]
        # The delayed first Offer still arrives afterwards, for the same lease.
        got_late = wait_for(
            lambda: any(o["xid"] == f"0x{XID_INTER_PENDING:08x}" for o in offers_on(client, "A")),
            4,
        )
        fast = [o for o in offers_on(client, "A") if o["xid"] == f"0x{XID_INTER_FAST:08x}"]
        late = [o for o in offers_on(client, "A") if o["xid"] == f"0x{XID_INTER_PENDING:08x}"]
        checks.add(
            "C12 zero-delay retransmit answered while first Offer pending",
            got_fast
            and got_other
            and got_late
            and fast[0]["yiaddr"] == late[0]["yiaddr"]
            and other_offer
            and other_offer[0]["yiaddr"] != fast[0]["yiaddr"],
            f"retransmit got {fast and fast[0]['yiaddr']} immediately, late Offer carried "
            f"{late and late[0]['yiaddr']} (same lease); other MAC got "
            f"{other_offer and other_offer[0]['yiaddr']} from the same pool meanwhile",
        )

        # --- C13: failed retransmission Offer keeps the lease ----------------
        sendfail_before = server.state()["stats"]["send_failed"]
        released_before = server.state()["stats"]["released_after_send_failure"]
        server.sendfail.arm(1)
        client.send_discover("A", XID_FAIL_KEPT)
        wait_for(lambda: server.state()["stats"]["send_failed"] > sendfail_before, 3)
        st = server.state()
        lease_kept = any(l["mac"] == client.mac_str for l in st["leases"][10])
        # The failure was one-shot: the next Discover is served normally.
        client.send_discover("A", XID_AFTER_FAIL)
        got_next = wait_for(
            lambda: any(o["xid"] == f"0x{XID_AFTER_FAIL:08x}" for o in offers_on(client, "A")),
            3,
        )
        checks.add(
            "C13 failed retransmission keeps the lease (Offer already sent)",
            st["stats"]["released_after_send_failure"] == released_before
            and lease_kept
            and got_next,
            f"send_failed +{st['stats']['send_failed'] - sendfail_before}, "
            f"released_after_send_failure unchanged at {released_before}, lease for "
            f"{client.mac_str} kept={lease_kept}, next Discover answered={got_next}",
        )

        summary = {
            "generated_at": time.time(),
            "checks": checks.results,
            "passed": sum(1 for c in checks.results if c["pass"]),
            "failed": sum(1 for c in checks.results if not c["pass"]),
            "server": server.state(),
            "relay": relay.state(),
            "client": client.state(),
        }
        if json_out:
            with open(json_out, "w", encoding="utf-8") as fh:
                json.dump(summary, fh, indent=2, ensure_ascii=False)
            print(f"\nwrote {json_out}", flush=True)
        print(f"\n{summary['passed']} passed, {summary['failed']} failed", flush=True)
        return 0 if summary["failed"] == 0 else 1
    finally:
        client.stop()
        relay.stop()
        server.stop()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Loopback self-test for the DHCP relay lab")
    parser.add_argument("--json", help="write a JSON report with full component state")
    args = parser.parse_args(argv)
    os.environ.setdefault("PYTHONUNBUFFERED", "1")
    return run(args.json)


if __name__ == "__main__":
    sys.exit(main())
