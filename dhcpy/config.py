"""Configuration objects for the DHCP relay lab.

All components are configured from environment variables so the same code
runs under Docker Compose (standard DHCP ports, real VLAN subnets) and in a
loopback demo (high unprivileged ports).
"""

from __future__ import annotations

import ipaddress
import json
import os
from dataclasses import dataclass, field

# Shared PXE / pool defaults -------------------------------------------------
SHARED_DNS = "10.255.255.53"
SHARED_TFTP = "10.255.255.10"
SHARED_BOOTFILE = "pxelinux.0"
LEASE_TIME = 300
REMOTE_ID = b"relay-shared-01"


@dataclass(frozen=True)
class Endpoint:
    host: str
    port: int

    def as_tuple(self) -> tuple[str, int]:
        return (self.host, int(self.port))

    def __str__(self) -> str:
        return f"{self.host}:{self.port}"


@dataclass(frozen=True)
class Pool:
    vlan: int
    cidr: str
    pool_start: str
    pool_end: str
    router: str
    domain: str

    @property
    def network(self) -> ipaddress.IPv4Network:
        return ipaddress.ip_network(self.cidr, strict=False)

    @property
    def subnet_mask(self) -> str:
        return str(self.network.netmask)

    def contains(self, ip: str) -> bool:
        return ipaddress.ip_address(ip) in self.network

    @property
    def name(self) -> str:
        return f"vlan{self.vlan}"

    @property
    def capacity(self) -> int:
        return int(ipaddress.ip_address(self.pool_end)) - int(
            ipaddress.ip_address(self.pool_start)
        ) + 1


def default_pools() -> dict[int, Pool]:
    return {
        10: Pool(
            vlan=10,
            cidr="10.10.10.0/24",
            pool_start="10.10.10.100",
            pool_end="10.10.10.199",
            router="10.10.10.1",
            domain="vlan10.lab",
        ),
        20: Pool(
            vlan=20,
            cidr="10.20.20.0/24",
            pool_start="10.20.20.100",
            pool_end="10.20.20.199",
            router="10.20.20.1",
            domain="vlan20.lab",
        ),
    }


@dataclass
class ServerConfig:
    bind: Endpoint = Endpoint("10.255.255.2", 67)
    server_id: str = "10.255.255.2"
    admin: Endpoint = Endpoint("0.0.0.0", 8081)
    relay_port: int = 67
    pools: dict[int, Pool] = field(default_factory=default_pools)
    default_delay: float = 0.0
    trusted_relays: list[str] = field(default_factory=list)

    def accepts_relay(self, giaddr: str) -> bool:
        """Option 82 is only trusted when it arrived from a relay (giaddr != 0)."""
        if not giaddr or giaddr == "0.0.0.0":
            return False
        return not self.trusted_relays or giaddr in self.trusted_relays

    @classmethod
    def from_env(cls) -> "ServerConfig":
        bind_host = os.environ.get("SERVER_BIND_IP", "10.255.255.2")
        bind_port = _env_int("SERVER_PORT", 67)
        pools = default_pools()
        raw_pools = os.environ.get("SERVER_POOLS")
        if raw_pools:
            pools = _parse_pools(raw_pools)
        return cls(
            bind=Endpoint(bind_host, bind_port),
            server_id=os.environ.get("SERVER_ID", bind_host),
            admin=Endpoint(
                os.environ.get("ADMIN_BIND", "0.0.0.0"),
                _env_int("ADMIN_PORT", 8081),
            ),
            relay_port=_env_int("SERVER_RELAY_PORT", 67),
            pools=pools,
            default_delay=_env_float("SERVER_DELAY", 0.0),
            trusted_relays=_parse_hosts(os.environ.get("SERVER_TRUSTED_RELAYS", "")),
        )


@dataclass(frozen=True)
class AccessPortConfig:
    name: str
    bind: Endpoint
    vlan: int


@dataclass
class RelayConfig:
    giaddr: Endpoint = Endpoint("10.255.255.1", 67)
    giaddr_value: str = "10.255.255.1"
    server: Endpoint = Endpoint("10.255.255.2", 67)
    access_ports: list[AccessPortConfig] = field(
        default_factory=lambda: [
            AccessPortConfig("A", Endpoint("10.0.0.1", 67), 10),
            AccessPortConfig("B", Endpoint("10.0.1.1", 67), 20),
        ]
    )
    admin: Endpoint = Endpoint("0.0.0.0", 8082)
    default_bindings: dict[str, int] = field(
        default_factory=lambda: {"A": 10, "B": 20}
    )
    allowed_vlans_list: list[int] = field(default_factory=lambda: [10, 20])
    allowed_server_hosts: list[str] = field(default_factory=list)

    def allowed_vlans(self) -> list[int]:
        return list(self.allowed_vlans_list)

    def accepts_server(self, host: str) -> bool:
        """Only Offers from the configured DHCP server(s) are honoured."""
        allowed = self.allowed_server_hosts or [self.server.host]
        return host in allowed

    @classmethod
    def from_env(cls) -> "RelayConfig":
        giaddr_host = os.environ.get("RELAY_GIADDR_IP", "10.255.255.1")
        raw_ports = os.environ.get("RELAY_ACCESS_PORTS")
        ports = (
            _parse_access_ports(raw_ports)
            if raw_ports
            else [
                AccessPortConfig("A", Endpoint("10.0.0.1", 67), 10),
                AccessPortConfig("B", Endpoint("10.0.1.1", 67), 20),
            ]
        )
        return cls(
            giaddr=Endpoint(giaddr_host, _env_int("RELAY_GIADDR_PORT", 67)),
            giaddr_value=os.environ.get("RELAY_GIADDR_VALUE", giaddr_host),
            server=Endpoint(
                os.environ.get("SERVER_HOST", "10.255.255.2"),
                _env_int("SERVER_PORT", 67),
            ),
            access_ports=ports,
            admin=Endpoint(
                os.environ.get("ADMIN_BIND", "0.0.0.0"),
                _env_int("ADMIN_PORT", 8082),
            ),
            default_bindings={
                p.name: int(os.environ.get(f"RELAY_PORT_{p.name}_VLAN") or p.vlan)
                for p in ports
            },
            allowed_vlans_list=_parse_vlans(os.environ.get("RELAY_ALLOWED_VLANS", "10,20")),
            allowed_server_hosts=_parse_hosts(os.environ.get("RELAY_ALLOWED_SERVERS", "")),
        )


@dataclass(frozen=True)
class ClientPortConfig:
    name: str
    bind: Endpoint
    relay: Endpoint
    initial_vlan: int = 10


@dataclass
class ClientConfig:
    mac: str = "02:00:00:aa:bb:cc"
    hostname: str = "pxe-clone"
    ports: list[ClientPortConfig] = field(
        default_factory=lambda: [
            ClientPortConfig("A", Endpoint("10.0.0.11", 68), Endpoint("10.0.0.1", 67), 10),
            ClientPortConfig("B", Endpoint("10.0.1.11", 68), Endpoint("10.0.1.1", 67), 20),
        ]
    )
    web: Endpoint = Endpoint("0.0.0.0", 8080)
    relay_admin_url: str = "http://10.255.255.1:8082"
    server_admin_url: str = "http://10.255.255.2:8081"

    @classmethod
    def from_env(cls) -> "ClientConfig":
        raw_ports = os.environ.get("CLIENT_PORTS")
        ports = (
            _parse_client_ports(raw_ports)
            if raw_ports
            else [
                ClientPortConfig("A", Endpoint("10.0.0.11", 68), Endpoint("10.0.0.1", 67), 10),
                ClientPortConfig("B", Endpoint("10.0.1.11", 68), Endpoint("10.0.1.1", 67), 20),
            ]
        )
        return cls(
            mac=os.environ.get("CLIENT_MAC", "02:00:00:aa:bb:cc"),
            hostname=os.environ.get("CLIENT_HOSTNAME", "pxe-clone"),
            ports=ports,
            web=Endpoint(
                os.environ.get("WEB_BIND", "0.0.0.0"),
                _env_int("WEB_PORT", 8080),
            ),
            relay_admin_url=os.environ.get(
                "RELAY_ADMIN_URL", "http://10.255.255.1:8082"
            ).rstrip("/"),
            server_admin_url=os.environ.get(
                "SERVER_ADMIN_URL", "http://10.255.255.2:8081"
            ).rstrip("/"),
        )


# --- env helpers ------------------------------------------------------------


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    try:
        return int(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer, got {raw!r}") from exc


def _env_float(name: str, default: float) -> float:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    try:
        return float(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be a number, got {raw!r}") from exc


def _parse_pools(raw: str) -> dict[int, Pool]:
    data = json.loads(raw)
    if not isinstance(data, list):
        raise ValueError("SERVER_POOLS must be a JSON list")
    pools: dict[int, Pool] = {}
    for item in data:
        try:
            pool = Pool(**item)
        except TypeError as exc:
            raise ValueError(f"bad pool definition {item!r}: {exc}") from exc
        net = pool.network
        if ipaddress.ip_address(pool.pool_start) not in net:
            raise ValueError(f"pool_start outside {pool.cidr}: {pool.pool_start}")
        if ipaddress.ip_address(pool.pool_end) not in net:
            raise ValueError(f"pool_end outside {pool.cidr}: {pool.pool_end}")
        pools[pool.vlan] = pool
    if not pools:
        raise ValueError("SERVER_POOLS must not be empty")
    return pools


def _parse_access_ports(raw: str) -> list[AccessPortConfig]:
    data = json.loads(raw)
    ports = []
    for item in data:
        ports.append(
            AccessPortConfig(
                name=str(item["name"]),
                bind=Endpoint(str(item["bind_ip"]), int(item["bind_port"])),
                vlan=int(item["vlan"]),
            )
        )
    if not ports:
        raise ValueError("RELAY_ACCESS_PORTS must not be empty")
    return ports


def _parse_hosts(raw: str) -> list[str]:
    return [part.strip() for part in raw.split(",") if part.strip()]


def _parse_vlans(raw: str) -> list[int]:
    vlans = []
    for part in raw.split(","):
        part = part.strip()
        if not part:
            continue
        vlans.append(int(part))
    if not vlans:
        raise ValueError("RELAY_ALLOWED_VLANS must not be empty")
    return vlans


def _parse_client_ports(raw: str) -> list[ClientPortConfig]:
    data = json.loads(raw)
    ports = []
    for item in data:
        ports.append(
            ClientPortConfig(
                name=str(item["name"]),
                bind=Endpoint(str(item["bind_ip"]), int(item["bind_port"])),
                relay=Endpoint(
                    str(item.get("relay_host", item["relay_ip"])),
                    int(item.get("relay_port", 67)),
                ),
                initial_vlan=int(item.get("vlan", 10)),
            )
        )
    if not ports:
        raise ValueError("CLIENT_PORTS must not be empty")
    return ports
