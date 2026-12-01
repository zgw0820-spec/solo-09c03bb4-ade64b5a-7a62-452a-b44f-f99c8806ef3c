"""PXE client-side harness with two access ports sharing one MAC + xid stream.

Both ports use the *same* MAC address (cloned VMs) and the *same* transaction
id for concurrent Discovers, which is exactly the ambiguity the relay's
Option 82 binding has to resolve.  Every Discover carries a fresh marker in
DHCP option 224 so concurrent transmissions remain distinguishable.
"""

from __future__ import annotations

import socket
import threading
import time
from collections import deque
from dataclasses import dataclass

from . import packets
from .config import ClientConfig


@dataclass
class PortState:
    name: str
    bind: tuple
    relay: tuple
    vlan: int
    sock: socket.socket | None = None
    thread: threading.Thread | None = None
    sent: deque = None  # type: ignore[assignment]
    offers: deque = None  # type: ignore[assignment]
    inflight: dict | None = None

    def __post_init__(self):
        self.sent = deque(maxlen=100)
        self.offers = deque(maxlen=100)
        self.inflight = {}

    def as_dict(self) -> dict:
        return {
            "name": self.name,
            "bind": f"{self.bind[0]}:{self.bind[1]}",
            "relay": f"{self.relay[0]}:{self.relay[1]}",
            "vlan": self.vlan,
            "sent": [dict(x) for x in reversed(self.sent)],
            "offers": [dict(x) for x in reversed(self.offers)],
            "inflight": list(self.inflight.values()),
        }


class ClientCore:
    def __init__(self, config: ClientConfig):
        self.config = config
        self.mac = packets.mac_to_bytes(config.mac)
        self.mac_str = packets.normalize_mac(config.mac)
        self._lock = threading.Lock()
        self.ports: dict[str, PortState] = {}
        for port in config.ports:
            self.ports[port.name] = PortState(
                name=port.name,
                bind=port.bind.as_tuple(),
                relay=port.relay.as_tuple(),
                vlan=port.initial_vlan,
            )
        self._stop = threading.Event()
        self._marker = int(time.time() * 1000) & 0xFFFFFFFF
        self.stats = {"sent": 0, "offers": 0, "stray_offers": 0}
        self._stray: deque = deque(maxlen=100)

    # --- lifecycle ---------------------------------------------------------
    def start(self) -> None:
        self._stop.clear()
        for state in self.ports.values():
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            sock.bind(state.bind)
            sock.settimeout(0.2)
            state.sock = sock
            state.thread = threading.Thread(
                target=self._receive_loop, args=(state,), name=f"client-{state.name}", daemon=True
            )
            state.thread.start()

    def stop(self) -> None:
        self._stop.set()
        for state in self.ports.values():
            if state.sock is not None:
                try:
                    state.sock.close()
                except OSError:
                    pass
        for state in self.ports.values():
            if state.thread is not None:
                state.thread.join(timeout=2)

    def _receive_loop(self, state: PortState) -> None:
        while not self._stop.is_set():
            try:
                data, addr = state.sock.recvfrom(4096)  # type: ignore[union-attr]
            except socket.timeout:
                continue
            except OSError:
                break
            parsed = packets.parse_bytes(data)
            if parsed is None or parsed.message_type != 2:
                # Only Offers belong on the client-facing side; Acknowledges,
                # Naks or stray garbage are not shown as received Offers.
                continue
            with self._lock:
                self.stats["offers"] += 1
                has_82 = parsed.relay_info is not None
                entry = {
                    "ts": time.time(),
                    "xid": f"0x{parsed.xid:08x}",
                    "mac": parsed.client_mac,
                    "yiaddr": parsed.bootp.yiaddr,
                    "router": parsed.option("router"),
                    "domain": _text(parsed.option("domain")),
                    "tftp": _text(parsed.option("tftp_server_name")),
                    "bootfile": _text(parsed.option("boot-file-name")),
                    "from": f"{addr[0]}:{addr[1]}",
                    "has_option82": has_82,
                    "marker": _marker_of(parsed),
                }
                state.offers.append(entry)
                marker = entry["marker"]
                if marker is not None and marker in state.inflight:
                    state.inflight[marker]["answered"] = True
                    state.inflight[marker]["answer_ts"] = entry["ts"]
                    state.inflight[marker]["yiaddr"] = entry["yiaddr"]
                else:
                    self.stats["stray_offers"] += 1
                    self._stray.append(dict(entry, port=state.name))

    # --- actions -----------------------------------------------------------
    def _next_marker(self) -> int:
        self._marker = (self._marker + 1) & 0xFFFFFFFF
        return self._marker

    def send_discover(self, port: str, xid: int, vlan: int | None = None, marker: int | None = None) -> dict:
        state = self.ports.get(port)
        if state is None:
            raise KeyError(f"unknown local port {port!r}")
        if vlan is not None:
            state.vlan = int(vlan)
        marker_value = marker if marker is not None else self._next_marker()
        payload = packets.build_discover(
            xid=xid,
            mac=self.mac,
            hostname=self.config.hostname,
            relay_requested=True,
            marker=marker_value,
        )
        record = {
            "marker": marker_value,
            "xid": f"0x{xid:08x}",
            "mac": self.mac_str,
            "vlan": state.vlan,
            "sent_at": time.time(),
            "answered": False,
        }
        with self._lock:
            record["payload_len"] = len(payload)
            state.sent.append(record)
            state.inflight[marker_value] = record
            # Bound the inflight map.
            while len(state.inflight) > 50:
                state.inflight.pop(next(iter(state.inflight)))
            self.stats["sent"] += 1
        if state.sock is None:
            raise RuntimeError("client sockets are not open")
        state.sock.sendto(payload, state.relay)
        return dict(record)

    def concurrent_discover(self, xid: int, vlans: dict[str, int] | None = None) -> dict:
        """Both ports transmit a Discover with the same MAC and same xid at once.

        All port threads leave a shared barrier before calling sendto(), so the
        two datagrams are emitted as close to simultaneously as the OS allows.
        """
        results: dict[str, dict] = {}
        fired: dict[str, float] = {}
        errors: list[str] = []
        barrier = threading.Barrier(len(self.ports))

        def fire(name: str) -> None:
            try:
                barrier.wait(timeout=5)
                vlan = vlans.get(name) if vlans else None
                results[name] = self.send_discover(name, xid, vlan=vlan)
                fired[name] = time.monotonic()
            except Exception as exc:  # pragma: no cover - surfaced to caller
                errors.append(f"{name}: {exc}")

        threads = [threading.Thread(target=fire, args=(name,)) for name in self.ports]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=10)
        if errors:
            raise RuntimeError("; ".join(errors))
        spread_ms = (max(fired.values()) - min(fired.values())) * 1000 if len(fired) > 1 else 0.0
        return {
            "xid": f"0x{xid:08x}",
            "spread_ms": round(spread_ms, 3),
            "sent": [results[name] for name in sorted(results)],
        }

    def state(self) -> dict:
        with self._lock:
            return {
                "role": "client",
                "mac": self.mac_str,
                "hostname": self.config.hostname,
                "ports": {name: state.as_dict() for name, state in self.ports.items()},
                "stats": dict(self.stats),
                "stray_offers": [dict(x) for x in reversed(self._stray)],
            }

    def get_port(self, name: str) -> PortState:
        return self.ports[name]


def _text(value) -> str | None:
    if value is None:
        return None
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace").rstrip("\x00")
    return str(value)


def _marker_of(parsed) -> int | None:
    raw = parsed.option(224)
    if raw is None:
        return None
    try:
        return int.from_bytes(bytes(raw), "big")
    except Exception:
        return None
