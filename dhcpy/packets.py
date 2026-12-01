"""Scapy packet helpers shared by the client, relay and server roles.

Packets are always built/parsed through Scapy (BOOTP / DHCP layers) so the
same wire format is exercised in the Docker lab and on a loopback demo.
"""

from __future__ import annotations

import random
from dataclasses import dataclass

from scapy.compat import raw as scapy_raw
from scapy.layers.dhcp import BOOTP, DHCP
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether

from . import option82

BOOTP_SERVER = 67
BOOTP_CLIENT = 68
DHCP_COOKIE = b"\x63\x82\x53\x63"
BOOTP_MIN_LEN = 300  # RFC 951 minimum BOOTP payload


@dataclass
class ParsedDhcp:
    packet: object  # full Scapy packet
    bootp: BOOTP
    dhcp: DHCP
    message_type: int | None
    options: list
    xid: int
    chaddr: bytes
    giaddr: str
    ciaddr: str
    relay_info: bytes | None

    def option(self, code_or_name, default=None):
        """Return the first option value matching a numeric code or name."""
        for opt in self.options:
            if not isinstance(opt, tuple) or len(opt) != 2:
                continue
            name, value = opt
            if isinstance(name, int) and name == code_or_name:
                return value
            if isinstance(code_or_name, str) and name == code_or_name:
                return value
        return default

    @property
    def client_mac(self) -> str:
        return ":".join(f"{b:02x}" for b in self.chaddr[:6])


def _parse(pkt) -> ParsedDhcp | None:
    if not pkt.haslayer(BOOTP) or not pkt.haslayer(DHCP):
        return None
    bootp = pkt[BOOTP]
    dhcp = pkt[DHCP]
    options = list(dhcp.options)
    msg_type = None
    for opt in options:
        if isinstance(opt, tuple) and opt[0] == "message-type":
            msg_type = int(opt[1])
            break
    relay_info = None
    for opt in options:
        if isinstance(opt, tuple) and (opt[0] == option82.OPTION_CODE or opt[0] == "relay_agent_information"):
            relay_info = bytes(opt[1])
            break
    return ParsedDhcp(
        packet=pkt,
        bootp=bootp,
        dhcp=dhcp,
        message_type=msg_type,
        options=options,
        xid=int(bootp.xid),
        chaddr=bytes(bootp.chaddr),
        giaddr=str(bootp.giaddr),
        ciaddr=str(bootp.ciaddr),
        relay_info=relay_info,
    )


def parse_packet(pkt) -> ParsedDhcp | None:
    return _parse(pkt)


def parse_bytes(data: bytes) -> ParsedDhcp | None:
    try:
        pkt = BOOTP(data)
    except Exception:
        return None
    return _parse(pkt)


def build_discover(
    xid: int,
    mac: bytes,
    hostname: str,
    relay_requested: bool = True,
    marker: int | None = None,
    giaddr: str = "0.0.0.0",
) -> bytes:
    """Build a DHCPv4 Discover from the PXE client.

    `marker` is an opaque per-transmission token stored in DHCP option 224 so
    tests (and the server's admin log) can tell apart otherwise identical
    retransmissions that share the same MAC and transaction id.
    """
    opts = [
        ("message-type", "discover"),
        ("client_id", b"\x01" + mac),
        ("hostname", hostname.encode()),
        ("vendor_class_id", b"PXEClient:Arch:00000:UNDI:002001"),
        ("param_req_list", [1, 3, 6, 43, 54, 60, 66, 67, 82]),
        ("max_dhcp_size", 1500),
    ]
    if relay_requested:
        # Ask the relay to add Option 82 (RFC 3046 awareness in the client).
        opts.append((82, b""))
    if marker is not None:
        opts.append((224, marker.to_bytes(4, "big")))
    opts.append("end")
    bootp = BOOTP(
        op=1,
        htype=1,
        hlen=6,
        hops=0,
        xid=xid & 0xFFFFFFFF,
        secs=0,
        flags=0x8000,
        ciaddr="0.0.0.0",
        yiaddr="0.0.0.0",
        siaddr="0.0.0.0",
        giaddr=giaddr,
        chaddr=mac + b"\x00" * 10,
    )
    return scapy_raw(bootp / DHCP(options=opts))


def build_offer(
    discover: ParsedDhcp,
    server_ip: str,
    yiaddr: str,
    pool,
    relay_info: bytes,
    broadcast: bool = True,
) -> bytes:
    """Build the Offer; echo the relay's Option 82 unchanged."""
    opts = [
        ("message-type", "offer"),
        ("server_id", server_ip),
        ("lease_time", 300),
        ("subnet_mask", pool.subnet_mask),
        ("router", pool.router),
        ("name_server", "10.255.255.53"),
        ("domain", pool.domain.encode()),
        ("tftp_server_name", b"10.255.255.10"),
        ("boot-file-name", b"pxelinux.0"),
        ("vendor_specific", bytes.fromhex("0601080aff0001")),  # PXE: boot from TFTP
        # Echo the client's opaque retransmission marker so a harness can match
        # Offers to the exact Discover that produced them.
        (224, discover.option(224)),
        (option82.OPTION_CODE, relay_info),
        "end",
    ]
    opts = [o for o in opts if not (isinstance(o, tuple) and o[0] == 224 and o[1] is None)]
    bootp = BOOTP(
        op=2,
        htype=1,
        hlen=6,
        hops=discover.bootp.hops,
        xid=discover.xid,
        secs=0,
        flags=discover.bootp.flags if broadcast else 0,
        ciaddr="0.0.0.0",
        yiaddr=yiaddr,
        siaddr="10.255.255.10",
        giaddr=discover.giaddr,
        chaddr=discover.chaddr,
    )
    return scapy_raw(bootp / DHCP(options=opts))


def rebuild_relayed(pkt, giaddr: str, giaddr_value: str, relay_info: bytes) -> bytes:
    """Forward a client Discover: set giaddr/hops, add/replace Option 82.

    Any client-supplied Option 82 is discarded and replaced (RFC 3046 §2.3.1
    says a relay must not accept one from the client).
    """
    options = [
        opt
        for opt in pkt[DHCP].options
        if not (
            isinstance(opt, tuple)
            and (opt[0] == option82.OPTION_CODE or opt[0] == "relay_agent_information")
        )
        and opt != "end"
    ]
    options.append((option82.OPTION_CODE, relay_info))
    options.append("end")
    pkt[DHCP].options = options
    pkt[BOOTP].giaddr = giaddr_value
    pkt[BOOTP].hops = int(pkt[BOOTP].hops) + 1
    return scapy_raw(pkt)


def strip_option82_and_forward(pkt) -> bytes:
    """Return raw bytes of a packet with Option 82 removed and an end marker."""
    options = [
        opt
        for opt in pkt[DHCP].options
        if not (
            isinstance(opt, tuple)
            and (opt[0] == option82.OPTION_CODE or opt[0] == "relay_agent_information")
        )
        and opt != "end"
    ]
    options.append("end")
    pkt[DHCP].options = options
    return scapy_raw(pkt)


def random_xid() -> int:
    return random.getrandbits(32)


def mac_to_bytes(mac: str) -> bytes:
    cleaned = mac.replace(":", "").replace("-", "").replace(".", "")
    if len(cleaned) != 12:
        raise ValueError(f"invalid MAC address: {mac!r}")
    return bytes.fromhex(cleaned)


def normalize_mac(mac: str) -> str:
    return ":".join(f"{b:02x}" for b in mac_to_bytes(mac))


def is_option82_empty(payload: bytes | None) -> bool:
    """An empty Option 82 (length 0) means "please insert" -> treat as absent."""
    return payload is None or payload == b""
