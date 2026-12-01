"""Loopback laboratory layout shared by the self-test and the no-Docker demo.

Address plan (all inside 127.0.0.0/8 so no privileges or interface setup are
needed):

    127.0.1.2:20067   DHCP server (relay-facing)
    127.0.2.1:20068   relay shared giaddr (receives all Offers)
    127.0.2.11:20069  relay access port A  (VLAN 10)
    127.0.2.12:20070  relay access port B  (VLAN 20)
    127.0.3.11:20071  client port A
    127.0.3.12:20072  client port B
"""

from __future__ import annotations

from .client import ClientCore
from .config import (
    AccessPortConfig,
    ClientConfig,
    ClientPortConfig,
    Endpoint,
    RelayConfig,
    ServerConfig,
    default_pools,
)
from .relay import RelayCore
from .server import DhcpServer

BASE_PORT = 20067
SERVER_IP = "127.0.1.2"
SERVER_PORT = BASE_PORT
RELAY_IP = "127.0.2.1"
RELAY_GIADDR_PORT = BASE_PORT + 1
RELAY_PORT_A = Endpoint("127.0.2.11", BASE_PORT + 2)
RELAY_PORT_B = Endpoint("127.0.2.12", BASE_PORT + 3)
CLIENT_PORT_A = Endpoint("127.0.3.11", BASE_PORT + 4)
CLIENT_PORT_B = Endpoint("127.0.3.12", BASE_PORT + 5)
CLIENT_MAC = "02:00:00:aa:bb:cc"


def server_config(admin_port: int = 18081) -> ServerConfig:
    return ServerConfig(
        bind=Endpoint(SERVER_IP, SERVER_PORT),
        server_id=SERVER_IP,
        admin=Endpoint("127.0.0.1", admin_port),
        relay_port=RELAY_GIADDR_PORT,
        pools=default_pools(),
    )


def relay_config(admin_port: int = 18082) -> RelayConfig:
    return RelayConfig(
        giaddr=Endpoint(RELAY_IP, RELAY_GIADDR_PORT),
        giaddr_value=RELAY_IP,
        server=Endpoint(SERVER_IP, SERVER_PORT),
        access_ports=[
            AccessPortConfig("A", RELAY_PORT_A, 10),
            AccessPortConfig("B", RELAY_PORT_B, 20),
        ],
        admin=Endpoint("127.0.0.1", admin_port),
    )


def client_config(web_port: int = 18080) -> ClientConfig:
    return ClientConfig(
        mac=CLIENT_MAC,
        hostname="pxe-clone",
        ports=[
            ClientPortConfig("A", CLIENT_PORT_A, RELAY_PORT_A, 10),
            ClientPortConfig("B", CLIENT_PORT_B, RELAY_PORT_B, 20),
        ],
        web=Endpoint("127.0.0.1", web_port),
        relay_admin_url="http://127.0.0.1:18082",
        server_admin_url="http://127.0.0.1:18081",
    )


def build_components(admin_ports=(18081, 18082, 18080)):
    server = DhcpServer(server_config(admin_ports[0]))
    relay = RelayCore(relay_config(admin_ports[1]))
    client = ClientCore(client_config(admin_ports[2]))
    return server, relay, client
