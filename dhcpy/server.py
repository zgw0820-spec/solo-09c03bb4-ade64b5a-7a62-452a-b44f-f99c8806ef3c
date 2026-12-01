"""DHCP server: allocate per-VLAN leases from the relay's Option 82.

The server is *relay-only*: it never learns the access VLAN from the UDP
source address, only from the Agent Circuit ID sub-option that the relay
inserted.  Offers echo that exact Option 82 back and carry the pool
selection in yiaddr / router / domain.

Leases are keyed by (VLAN, MAC) so that the same cloned MAC appearing on two
access VLANs at once can hold one lease in each pool independently.
"""

from __future__ import annotations

import ipaddress
import socket
import threading
import time
from collections import deque
from dataclasses import dataclass

from . import option82, packets
from .config import LEASE_TIME, SHARED_BOOTFILE, SHARED_DNS, SHARED_TFTP, ServerConfig


@dataclass
class Lease:
    vlan: int
    ip: str
    mac: str
    xid: int
    binding: str | None
    pool: str
    granted_at: float
    # Offers for this allocation that were handed to the socket successfully.
    offers_sent: int = 0
    # Offers still waiting on a delay timer or being sent right now.
    offers_pending: int = 0


@dataclass
class ServerLogEntry:
    ts: float
    kind: str
    detail: str

    def as_dict(self) -> dict:
        return {"ts": self.ts, "kind": self.kind, "detail": self.detail}


class LeaseManager:
    """Address ownership per (VLAN, MAC).

    Every successful ``allocate()`` reserves exactly one Offer attempt:
    ``offers_pending`` is incremented under the lock and the caller must
    report the attempt's outcome with ``offer_finished()`` exactly once.
    A lease whose first Offer could not be sent - and which has no other
    Offer waiting or in flight - is released immediately so the address can
    serve the next Discover instead of staying pinned to a dead MAC.
    """

    def __init__(self, pools):
        self._pools = pools
        self._leases: dict[int, dict[str, Lease]] = {vlan: {} for vlan in pools}
        self._by_client: dict[tuple[int, str], Lease] = {}
        self._lock = threading.Lock()

    def allocate(self, vlan: int, mac: str, xid: int, binding: str | None) -> Lease | None:
        """Return the Lease for (vlan, mac), or None when the pool is exhausted/unknown."""
        with self._lock:
            pool = self._pools.get(vlan)
            if pool is None:
                return None
            key = (vlan, mac)
            existing = self._by_client.get(key)
            if existing is not None:
                # Same client, same VLAN: renew the same address (idempotent retransmit).
                existing.xid = xid
                existing.binding = binding
                existing.offers_pending += 1
                return existing
            used = set(self._leases[vlan].keys())
            for offset in range(pool.capacity):
                candidate = str(
                    ipaddress.ip_address(int(ipaddress.ip_address(pool.pool_start)) + offset)
                )
                if candidate in used:
                    continue
                lease = Lease(
                    vlan=vlan,
                    ip=candidate,
                    mac=mac,
                    xid=xid,
                    binding=binding,
                    pool=f"vlan{vlan}",
                    granted_at=time.time(),
                    offers_pending=1,
                )
                self._leases[vlan][candidate] = lease
                self._by_client[key] = lease
                return lease
            return None

    def offer_finished(self, lease: Lease, success: bool) -> bool:
        """Record the outcome of one Offer send attempt for ``lease``.

        Returns True when the lease was released: the send failed, no Offer
        for this allocation was ever sent successfully, and no other Offer is
        still waiting on a timer or being sent.  When a previous Offer did go
        out, or another Offer is still pending, the address stays owned.
        """
        with self._lock:
            if lease.offers_pending > 0:
                lease.offers_pending -= 1
            if success:
                lease.offers_sent += 1
                return False
            if lease.offers_sent > 0 or lease.offers_pending > 0:
                return False
            key = (lease.vlan, lease.mac)
            if self._by_client.get(key) is not lease:
                # Already released/reset, or a newer allocation owns the key.
                return False
            del self._by_client[key]
            if self._leases.get(lease.vlan, {}).get(lease.ip) is lease:
                del self._leases[lease.vlan][lease.ip]
            return True

    def release(self, vlan: int, mac: str) -> bool:
        with self._lock:
            key = (vlan, mac)
            lease = self._by_client.pop(key, None)
            if lease is None:
                return False
            if self._leases.get(lease.vlan, {}).get(lease.ip) is lease:
                del self._leases[lease.vlan][lease.ip]
            return True

    def reset(self) -> None:
        with self._lock:
            self._leases = {vlan: {} for vlan in self._pools}
            self._by_client.clear()

    def snapshot(self) -> dict:
        with self._lock:
            return {
                vlan: [
                    self._lease_dict(lease)
                    for lease in sorted(leases.values(), key=lambda x: ipaddress.ip_address(x.ip))
                ]
                for vlan, leases in self._leases.items()
            }

    @staticmethod
    def _lease_dict(lease: Lease) -> dict:
        return {
            "vlan": lease.vlan,
            "ip": lease.ip,
            "mac": lease.mac,
            "xid": f"0x{lease.xid:08x}",
            "binding": lease.binding,
            "pool": lease.pool,
            "granted_at": lease.granted_at,
            "offers_sent": lease.offers_sent,
            "offers_pending": lease.offers_pending,
        }


class DelayController:
    """Reply delay: either one-shot (next Offer) or sticky (every Offer)."""

    def __init__(self, default: float = 0.0):
        self._one_shot: float | None = None
        self._sticky: float = max(0.0, float(default))
        self._lock = threading.Lock()

    def arm(self, seconds: float, sticky: bool = False) -> None:
        value = max(0.0, min(float(seconds), 60.0))
        with self._lock:
            if sticky:
                self._sticky = value
            else:
                self._one_shot = value

    def clear(self) -> None:
        with self._lock:
            self._one_shot = None
            self._sticky = 0.0

    def consume(self) -> float:
        with self._lock:
            if self._one_shot is not None:
                value, self._one_shot = self._one_shot, None
                return value
            return self._sticky

    def state(self) -> dict:
        with self._lock:
            return {"one_shot": self._one_shot, "sticky": self._sticky}


class SendFailController:
    """Inject UDP send failures for Offers: one-shot (next N sends) or sticky.

    A test hook for rehearsing sendto() errors deterministically: the injected
    failure takes exactly the same path as a real OSError from the socket.
    """

    def __init__(self):
        self._remaining: int = 0
        self._sticky: bool = False
        self._lock = threading.Lock()

    def arm(self, times: int = 1, sticky: bool = False) -> None:
        with self._lock:
            if sticky:
                self._sticky = True
            else:
                self._remaining = max(0, min(int(times), 100))

    def clear(self) -> None:
        with self._lock:
            self._remaining = 0
            self._sticky = False

    def consume(self) -> bool:
        with self._lock:
            if self._sticky:
                return True
            if self._remaining > 0:
                self._remaining -= 1
                return True
            return False

    def state(self) -> dict:
        with self._lock:
            return {"remaining": self._remaining, "sticky": self._sticky}


class DhcpServer:
    def __init__(self, config: ServerConfig):
        self.config = config
        self.leases = LeaseManager(config.pools)
        self.delay = DelayController(config.default_delay)
        self.sendfail = SendFailController()
        self.log: deque[ServerLogEntry] = deque(maxlen=500)
        self._lock = threading.Lock()
        self._sock: socket.socket | None = None
        self._running = False
        self._thread: threading.Thread | None = None
        self._timers: set[threading.Timer] = set()
        self.stats = {
            "received": 0,
            "offered": 0,
            "no_option82": 0,
            "untrusted_option82": 0,
            "unknown_vlan": 0,
            "exhausted": 0,
            "bad_packet": 0,
            "send_failed": 0,
            "released_after_send_failure": 0,
        }
        self._offers: deque[dict] = deque(maxlen=200)

    # --- lifecycle ---------------------------------------------------------
    def start(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.bind(self.config.bind.as_tuple())
        sock.settimeout(0.2)
        self._sock = sock
        self._running = True
        self._thread = threading.Thread(target=self._loop, name="dhcp-server", daemon=True)
        self._thread.start()
        self._record("start", f"listening on {self.config.bind}")

    def stop(self) -> None:
        self._running = False
        for timer in list(self._timers):
            timer.cancel()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
        if self._thread is not None:
            self._thread.join(timeout=2)

    def _loop(self) -> None:
        while self._running:
            try:
                data, addr = self._sock.recvfrom(4096)  # type: ignore[union-attr]
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                self.handle_datagram(data, addr)
            except Exception as exc:  # pragma: no cover - defensive
                self._record("error", f"handler crashed: {exc}")

    # --- packet handling ---------------------------------------------------
    def handle_datagram(self, data: bytes, addr) -> dict | None:
        """Synchronous handler; returns the Offer bytes when sent immediately."""
        with self._lock:
            self.stats["received"] += 1
        parsed = packets.parse_bytes(data)
        if parsed is None or parsed.message_type != 1:  # DISCOVER
            with self._lock:
                self.stats["bad_packet"] += 1
            self._record("drop", f"non-Discover or unparsable datagram from {addr[0]}:{addr[1]}")
            return None

        relay_info = parsed.relay_info
        if packets.is_option82_empty(relay_info):
            with self._lock:
                self.stats["no_option82"] += 1
            self._record(
                "drop",
                f"xid=0x{parsed.xid:08x} giaddr={parsed.giaddr}: no Option 82 "
                "(direct client or non-aware relay) - ignored",
            )
            return None

        if not self.config.accepts_relay(parsed.giaddr):
            # RFC 3046: Option 82 is relay-supplied. A client that injects one
            # directly (giaddr = 0) must not be able to pick its own VLAN pool.
            with self._lock:
                self.stats["untrusted_option82"] += 1
            self._record(
                "drop",
                f"xid=0x{parsed.xid:08x} giaddr={parsed.giaddr}: Option 82 not from a "
                "trusted relay - ignored",
            )
            return None

        try:
            info = option82.decode(relay_info)
        except option82.Option82Error as exc:
            with self._lock:
                self.stats["no_option82"] += 1
            self._record("drop", f"xid=0x{parsed.xid:08x}: malformed Option 82 ({exc})")
            return None

        vlan = info["vlan"]
        if vlan not in self.config.pools:
            with self._lock:
                self.stats["unknown_vlan"] += 1
            self._record("drop", f"xid=0x{parsed.xid:08x}: no pool for VLAN {vlan!r}")
            return None

        lease = self.leases.allocate(vlan, parsed.client_mac, parsed.xid, info["binding"])
        if lease is None:
            with self._lock:
                self.stats["exhausted"] += 1
            self._record("drop", f"xid=0x{parsed.xid:08x}: VLAN {vlan} pool exhausted")
            return None
        ip, pool_name = lease.ip, lease.pool

        delay = self.delay.consume()
        self._record(
            "discover",
            f"xid=0x{parsed.xid:08x} mac={parsed.client_mac} giaddr={parsed.giaddr} "
            f"port={info['port']} vlan={vlan} binding={info['binding']} -> pool {pool_name}, "
            f"yiaddr={ip}" + (f", reply delayed {delay:.2f}s" if delay else ""),
        )
        if delay:
            # Do not block the receive loop: the Offer is sent on a timer, which is
            # what gives the operator time to re-bind the relay port meanwhile.
            timer = threading.Timer(
                delay, self._send_offer, args=(parsed, lease, relay_info, vlan, pool_name, delay)
            )
            timer.daemon = True
            with self._lock:
                self._timers.add(timer)
            timer.start()
            return None

        return self._send_offer(parsed, lease, relay_info, vlan, pool_name, 0.0)

    def _send_offer(self, parsed, lease: Lease, relay_info: bytes, vlan: int, pool_name: str, delay: float) -> bytes | None:
        for timer in list(self._timers):
            if not timer.is_alive():
                self._timers.discard(timer)
        pool = self.config.pools[vlan]
        ip = lease.ip
        offer = packets.build_offer(
            parsed, server_ip=self.config.server_id, yiaddr=ip, pool=pool, relay_info=relay_info
        )
        dest = (
            (parsed.giaddr, self.config.relay_port)
            if parsed.giaddr != "0.0.0.0"
            else ("255.255.255.255", 68)
        )
        sent = False
        if self._sock is not None and self._running:
            try:
                if self.sendfail.consume():
                    raise OSError("send failure injected via /api/sendfail")
                self._sock.sendto(offer, dest)
                sent = True
            except OSError as exc:
                with self._lock:
                    self.stats["send_failed"] += 1
                self._record("error", f"send to relay {dest[0]}:{dest[1]} failed: {exc}")
        released = self.leases.offer_finished(lease, success=sent)
        if not sent:
            if released:
                # First Offer for this allocation never went out and no other
                # Offer is waiting or in flight: free the address right away
                # so the next Discover can use it.
                with self._lock:
                    self.stats["released_after_send_failure"] += 1
                self._record(
                    "release",
                    f"xid=0x{parsed.xid:08x} mac={lease.mac} vlan={vlan}: released {lease.ip} "
                    f"back to pool {pool_name} (first Offer could not be sent)",
                )
            return None
        with self._lock:
            self.stats["offered"] += 1
            self._offers.append(
                {
                    "ts": time.time(),
                    "xid": f"0x{parsed.xid:08x}",
                    "mac": parsed.client_mac,
                    "vlan": vlan,
                    "binding": option82.decode(relay_info)["binding"],
                    "yiaddr": ip,
                    "relay": f"{dest[0]}:{dest[1]}",
                    "delay": delay,
                }
            )
        self._record(
            "offer",
            f"xid=0x{parsed.xid:08x} mac={parsed.client_mac} vlan={vlan} pool={pool_name} "
            f"yiaddr={ip} -> relay {dest[0]}:{dest[1]} "
            f"(Option 82 echoed unchanged, delay={delay:.2f}s)",
        )
        return offer

    # --- introspection -----------------------------------------------------
    def _record(self, kind: str, detail: str) -> None:
        with self._lock:
            self.log.append(ServerLogEntry(ts=time.time(), kind=kind, detail=detail))

    def state(self) -> dict:
        with self._lock:
            log = [e.as_dict() for e in self.log]
            stats = dict(self.stats)
            offers = [dict(o) for o in reversed(self._offers)]
        return {
            "role": "server",
            "server_id": self.config.server_id,
            "bind": str(self.config.bind),
            "pools": [
                {
                    "vlan": p.vlan,
                    "cidr": p.cidr,
                    "range": f"{p.pool_start}-{p.pool_end}",
                    "router": p.router,
                    "domain": p.domain,
                    "dns": SHARED_DNS,
                    "tftp": SHARED_TFTP,
                    "bootfile": SHARED_BOOTFILE,
                    "lease_time": LEASE_TIME,
                }
                for p in self.config.pools.values()
            ],
            "delay": self.delay.state(),
            "sendfail": self.sendfail.state(),
            "leases": self.leases.snapshot(),
            "offers": offers,
            "stats": stats,
            "log": list(reversed(log)),
        }
