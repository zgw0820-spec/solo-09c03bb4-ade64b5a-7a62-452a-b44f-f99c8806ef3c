"""DHCPv4 relay with per-access-port Option 82 and stale-binding filtering.

Design
------
* Each access port (VLAN) has its own client-facing UDP socket.  The port a
  Discover arrived on is therefore known without trusting packet contents.
* Both ports share ONE relay address (``giaddr``).  Every Discover sent to the
  server carries that same giaddr plus Option 82 identifying
  ``port / vlan / binding-id``.
* Every (re)binding of a port produces a fresh, monotonically increasing
  binding id.  A delayed Offer is only forwarded when its Option 82 carries the
  binding id that is *currently* installed on that port.  Switching a port from
  VLAN 10 -> 20 -> 10 therefore invalidates the first Offer even though the
  current VLAN is 10 again.
* Offers are forwarded only to the client address that sent the matching
  Discover, using that access port's socket, after Option 82 is removed.
"""

from __future__ import annotations

import socket
import threading
import time
from collections import deque
from dataclasses import dataclass

from . import option82, packets
from .config import RelayConfig, REMOTE_ID


@dataclass
class Binding:
    port: str
    vlan: int
    binding_id: str
    generation: int
    updated_at: float

    def as_dict(self) -> dict:
        return {
            "port": self.port,
            "vlan": self.vlan,
            "binding_id": self.binding_id,
            "generation": self.generation,
            "updated_at": self.updated_at,
        }


@dataclass
class Pending:
    binding_id: str
    port: str
    vlan: int
    xid: int
    mac: str
    client_addr: tuple
    sent_at: float
    marker: int | None = None


@dataclass
class RelayLogEntry:
    ts: float
    kind: str
    detail: str

    def as_dict(self) -> dict:
        return {"ts": self.ts, "kind": self.kind, "detail": self.detail}


class RelayCore:
    def __init__(self, config: RelayConfig):
        self.config = config
        self._bindings: dict[str, Binding] = {}
        self._generation: dict[str, int] = {}
        for port in config.access_ports:
            initial_vlan = int(config.default_bindings.get(port.name, port.vlan))
            self._generation[port.name] = 1
            self._bindings[port.name] = Binding(
                port=port.name,
                vlan=initial_vlan,
                binding_id=self._make_binding_id(port.name, 1),
                generation=1,
                updated_at=time.time(),
            )
        self._pending: dict[tuple[str, int, str], Pending] = {}
        self._pending_lock = threading.Lock()
        self._log: deque[RelayLogEntry] = deque(maxlen=800)
        self._log_lock = threading.Lock()
        self.stats = {
            "discover_in": 0,
            "discover_relayed": 0,
            "offer_in": 0,
            "offer_forwarded": 0,
            "drop_stale_binding": 0,
            "drop_unknown_pending": 0,
            "drop_bad_offer": 0,
            "drop_unknown_port": 0,
            "drop_no_option82": 0,
            "drop_unknown_server": 0,
            "malformed_discover": 0,
        }
        self._sockets: dict[str, socket.socket] = {}
        self._giaddr_sock: socket.socket | None = None
        self._threads: list[threading.Thread] = []
        self._stop = threading.Event()
        self._running = False
        self._forwarded: deque[dict] = deque(maxlen=200)
        self._dropped: deque[dict] = deque(maxlen=200)

    # --- configuration -----------------------------------------------------
    @staticmethod
    def _make_binding_id(port: str, generation: int) -> str:
        return f"{port}-{generation:06d}"

    def bind_port(self, port: str, vlan: int) -> Binding:
        """Install a new VLAN binding on an access port (new binding id)."""
        if port not in self._bindings:
            raise KeyError(f"unknown access port {port!r}")
        if vlan not in self.config.allowed_vlans():
            raise ValueError(
                f"VLAN {vlan} is not one of the lab VLANs {self.config.allowed_vlans()}"
            )
        with self._pending_lock:
            self._generation[port] += 1
            gen = self._generation[port]
            binding = Binding(
                port=port,
                vlan=int(vlan),
                binding_id=self._make_binding_id(port, gen),
                generation=gen,
                updated_at=time.time(),
            )
            self._bindings[port] = binding
            # Discovers relayed under the old binding can never be answered now;
            # drop them so the pending table does not grow with dead entries.
            for key in [k for k in self._pending if k[0] != binding.binding_id and k[0].startswith(f"{port}-")]:
                del self._pending[key]
        self._record(
            "rebind",
            f"port {port} -> VLAN {vlan}, new binding {binding.binding_id}; "
            "any Offer carrying an older binding id will be dropped",
        )
        return binding

    # --- lifecycle ---------------------------------------------------------
    def start(self) -> None:
        self._stop.clear()
        self._running = True
        try:
            for port in self.config.access_ports:
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
                sock.bind(port.bind.as_tuple())
                sock.settimeout(0.2)
                self._sockets[port.name] = sock
                thread = threading.Thread(
                    target=self._access_loop, args=(port.name, sock), name=f"relay-{port.name}", daemon=True
                )
                thread.start()
                self._threads.append(thread)

            giaddr_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            giaddr_sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            giaddr_sock.bind(self.config.giaddr.as_tuple())
            giaddr_sock.settimeout(0.2)
        except OSError:
            # Partially started: close whatever did bind before propagating.
            self.stop()
            raise
        self._giaddr_sock = giaddr_sock
        offer_thread = threading.Thread(target=self._offer_loop, name="relay-offers", daemon=True)
        offer_thread.start()
        self._threads.append(offer_thread)
        self._record(
            "start",
            f"giaddr {self.config.giaddr.host} shared by ports "
            + ", ".join(f"{p.name}(vlan {self._bindings[p.name].vlan})" for p in self.config.access_ports)
            + f"; listening for Offers on {self.config.giaddr}",
        )

    def stop(self) -> None:
        self._running = False
        self._stop.set()
        for sock in list(self._sockets.values()):
            try:
                sock.close()
            except OSError:
                pass
        if self._giaddr_sock is not None:
            try:
                self._giaddr_sock.close()
            except OSError:
                pass
        for thread in self._threads:
            thread.join(timeout=2)
        self._sockets.clear()
        self._threads.clear()
        self._giaddr_sock = None

    def _access_loop(self, port: str, sock: socket.socket) -> None:
        while not self._stop.is_set():
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                self.handle_client_datagram(port, data, addr)
            except Exception as exc:  # pragma: no cover - defensive
                self._record("error", f"port {port} handler crashed: {exc}")

    def _offer_loop(self) -> None:
        assert self._giaddr_sock is not None
        while not self._stop.is_set():
            try:
                data, addr = self._giaddr_sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                self.handle_offer_datagram(data, addr)
            except Exception as exc:  # pragma: no cover - defensive
                self._record("error", f"offer handler crashed: {exc}")

    # --- ingress -----------------------------------------------------------
    def handle_client_datagram(self, port_name: str, data: bytes, client_addr) -> None:
        self.stats["discover_in"] += 1
        parsed = packets.parse_bytes(data)
        if parsed is None or parsed.message_type != 1:
            self.stats["malformed_discover"] += 1
            self._record("drop", f"port {port_name}: not a DHCP Discover from {client_addr[0]}:{client_addr[1]}")
            return
        binding = self._bindings.get(port_name)
        if binding is None:
            self.stats["drop_unknown_port"] += 1
            return
        if binding.vlan not in self.config.allowed_vlans():
            # Fail closed: never tag a Discover with a VLAN whose pool we cannot
            # vouch for (e.g. a stale binding from a previous run).
            self.stats["drop_unknown_port"] += 1
            self._record(
                "drop",
                f"port {port_name}: current binding VLAN {binding.vlan} is not in "
                f"{self.config.allowed_vlans()} - Discover not relayed",
            )
            return
        relay_info = option82.encode(port_name, binding.vlan, binding.binding_id)
        try:
            relayed = packets.rebuild_relayed(
                parsed.packet,
                giaddr=self.config.giaddr.host,
                giaddr_value=self.config.giaddr_value,
                relay_info=relay_info,
            )
        except Exception as exc:
            self.stats["malformed_discover"] += 1
            self._record("drop", f"port {port_name}: could not relay: {exc}")
            return

        marker_value = None
        parsed_marker = parsed.option(224)
        if parsed_marker is not None:
            try:
                marker_value = int.from_bytes(bytes(parsed_marker), "big")
            except Exception:
                marker_value = None

        pending = Pending(
            binding_id=binding.binding_id,
            port=port_name,
            vlan=binding.vlan,
            xid=parsed.xid,
            mac=parsed.client_mac,
            client_addr=(client_addr[0], client_addr[1]),
            sent_at=time.time(),
            marker=marker_value,
        )
        with self._pending_lock:
            key = (binding.binding_id, parsed.xid, parsed.client_mac)
            self._pending[key] = pending
            self._prune_pending_locked()

        if self._giaddr_sock is None:
            return
        try:
            self._giaddr_sock.sendto(relayed, self.config.server.as_tuple())
        except OSError as exc:
            self._record("error", f"could not reach server {self.config.server}: {exc}")
            return
        self.stats["discover_relayed"] += 1
        self._record(
            "discover",
            f"port {port_name} vlan {binding.vlan} binding {binding.binding_id}: "
            f"xid=0x{parsed.xid:08x} mac={parsed.client_mac} from {pending.client_addr[0]}:{pending.client_addr[1]} "
            f"-> server {self.config.server} (giaddr={self.config.giaddr_value}, Option 82 added)",
        )

    def handle_offer_datagram(self, data: bytes, addr) -> None:
        self.stats["offer_in"] += 1
        parsed = packets.parse_bytes(data)
        if parsed is None or parsed.message_type != 2:
            self.stats["drop_bad_offer"] += 1
            self._record("drop", f"from {addr[0]}:{addr[1]}: not a DHCP Offer")
            return
        if parsed.giaddr != self.config.giaddr_value:
            self._drop_bad(parsed, f"giaddr {parsed.giaddr} is not shared relay address")
            return
        if not self.config.accepts_server(addr[0]):
            self.stats["drop_unknown_server"] += 1
            self._record(
                "drop",
                f"Offer from {addr[0]}:{addr[1]} rejected: not a configured DHCP server "
                f"({', '.join(self.config.allowed_server_hosts)})",
            )
            return
        relay_info = parsed.relay_info
        if not relay_info:
            self.stats["drop_no_option82"] += 1
            self._record("drop", f"xid=0x{parsed.xid:08x}: Offer has no Option 82, cannot route it")
            return
        try:
            info = option82.decode(relay_info)
        except option82.Option82Error as exc:
            self._drop_bad(parsed, f"malformed Option 82: {exc}")
            return

        port = info["port"]
        binding = self._bindings.get(port)
        if binding is None:
            self.stats["drop_unknown_port"] += 1
            self._record("drop", f"xid=0x{parsed.xid:08x}: Option 82 names unknown port {port!r}")
            return
        if (
            info["binding"] != binding.binding_id
            or info["vlan"] != binding.vlan
            or info["remote_id"] != REMOTE_ID
        ):
            self.stats["drop_stale_binding"] += 1
            self._record(
                "stale",
                f"xid=0x{parsed.xid:08x}: late Offer for port {port} binding "
                f"{info['binding']}/vlan {info['vlan']} but current binding is "
                f"{binding.binding_id}/vlan {binding.vlan} - dropped before forwarding",
            )
            self._dropped.append(
                {
                    "ts": time.time(),
                    "reason": "stale-binding",
                    "port": port,
                    "offer_binding": info["binding"],
                    "offer_vlan": info["vlan"],
                    "current_binding": binding.binding_id,
                    "current_vlan": binding.vlan,
                    "xid": f"0x{parsed.xid:08x}",
                    "yiaddr": parsed.bootp.yiaddr,
                }
            )
            return

        key = (binding.binding_id, parsed.xid, parsed.client_mac)
        with self._pending_lock:
            pending = self._pending.get(key)
            if pending is not None:
                del self._pending[key]
        if pending is None:
            self.stats["drop_unknown_pending"] += 1
            self._record(
                "drop",
                f"xid=0x{parsed.xid:08x} mac={parsed.client_mac}: no matching Discover "
                f"for binding {binding.binding_id} (duplicate or unsolicited Offer)",
            )
            return
        if pending.port != port or pending.vlan != binding.vlan:
            self._drop_bad(parsed, "pending request does not match Option 82 port/vlan")
            return

        sock = self._sockets.get(port)
        if sock is None:
            self._drop_bad(parsed, f"access socket for port {port} is not open")
            return
        try:
            forwarded = packets.strip_option82_and_forward(parsed.packet)
            sock.sendto(forwarded, pending.client_addr)
        except OSError as exc:
            self._record("error", f"forwarding to {pending.client_addr} failed: {exc}")
            return
        self.stats["offer_forwarded"] += 1
        entry = {
            "ts": time.time(),
            "xid": f"0x{parsed.xid:08x}",
            "mac": parsed.client_mac,
            "port": port,
            "vlan": binding.vlan,
            "binding": binding.binding_id,
            "yiaddr": parsed.bootp.yiaddr,
            "client": f"{pending.client_addr[0]}:{pending.client_addr[1]}",
            "delay": round(time.time() - pending.sent_at, 3),
        }
        self._forwarded.append(entry)
        self._record(
            "forward",
            f"port {port} vlan {binding.vlan} binding {binding.binding_id}: "
            f"xid=0x{parsed.xid:08x} yiaddr={parsed.bootp.yiaddr} -> "
            f"{pending.client_addr[0]}:{pending.client_addr[1]} (Option 82 stripped)",
        )

    def _drop_bad(self, parsed, reason: str) -> None:
        self.stats["drop_bad_offer"] += 1
        self._record("drop", f"xid=0x{parsed.xid:08x}: {reason}")
        self._dropped.append(
            {
                "ts": time.time(),
                "reason": "bad-offer",
                "detail": reason,
                "xid": f"0x{parsed.xid:08x}",
                "yiaddr": parsed.bootp.yiaddr,
            }
        )

    def _prune_pending_locked(self, max_age: float = 120.0, max_entries: int = 500) -> None:
        now = time.time()
        stale_keys = [k for k, p in self._pending.items() if now - p.sent_at > max_age]
        for key in stale_keys:
            del self._pending[key]
        while len(self._pending) > max_entries:
            oldest = min(self._pending, key=lambda k: self._pending[k].sent_at)
            del self._pending[oldest]

    # --- introspection -----------------------------------------------------
    def _record(self, kind: str, detail: str) -> None:
        with self._log_lock:
            self._log.append(RelayLogEntry(ts=time.time(), kind=kind, detail=detail))

    def state(self) -> dict:
        with self._pending_lock:
            pending = [
                {
                    "binding": p.binding_id,
                    "port": p.port,
                    "vlan": p.vlan,
                    "xid": f"0x{p.xid:08x}",
                    "mac": p.mac,
                    "client": f"{p.client_addr[0]}:{p.client_addr[1]}",
                    "age": round(time.time() - p.sent_at, 3),
                }
                for p in sorted(self._pending.values(), key=lambda p: p.sent_at)
            ]
        with self._log_lock:
            log = [e.as_dict() for e in self._log]
        return {
            "role": "relay",
            "giaddr": self.config.giaddr_value,
            "giaddr_listen": str(self.config.giaddr),
            "server": str(self.config.server),
            "bindings": {name: b.as_dict() for name, b in self._bindings.items()},
            "access_ports": [
                {"name": p.name, "bind": str(p.bind), "initial_vlan": p.vlan}
                for p in self.config.access_ports
            ],
            "pending": pending,
            "forwarded": [dict(x) for x in reversed(self._forwarded)],
            "dropped": [dict(x) for x in reversed(self._dropped)],
            "stats": dict(self.stats),
            "log": list(reversed(log)),
        }
