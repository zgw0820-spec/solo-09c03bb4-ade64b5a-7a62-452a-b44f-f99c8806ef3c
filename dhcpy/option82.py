"""RFC 3046 DHCP Relay Agent Information (Option 82) helpers.

The relay in this lab encodes exactly two sub-options:

    sub-option 1 (Agent Circuit ID)  -> b"port=A;vlan=10;bind=<binding id>"
    sub-option 2 (Agent Remote ID)   -> b"relay-shared-01"   (shared relay id)

The circuit id carries the *binding id* so that a late Offer can be
correlated with the exact relay port + VLAN binding that produced the
Discover, not merely with the VLAN currently configured on that port.
"""

from __future__ import annotations

OPTION_CODE = 82
SUB_CIRCUIT_ID = 1
SUB_REMOTE_ID = 2
REMOTE_ID = b"relay-shared-01"

MAX_OPTION_LEN = 255


class Option82Error(ValueError):
    pass


def _suboption(code: int, value: bytes) -> bytes:
    if not 0 <= code <= 255:
        raise Option82Error(f"sub-option code out of range: {code}")
    if len(value) > 255:
        raise Option82Error(f"sub-option {code} too long: {len(value)} bytes")
    return bytes([code, len(value)]) + value


def encode(port: str, vlan: int, binding: str, remote_id: bytes = REMOTE_ID) -> bytes:
    """Build the raw Option 82 payload (without the 82/len TLV header)."""
    if not port:
        raise Option82Error("port must not be empty")
    if not binding:
        raise Option82Error("binding must not be empty")
    circuit = f"port={port};vlan={vlan};bind={binding}".encode("ascii")
    payload = _suboption(SUB_CIRCUIT_ID, circuit) + _suboption(SUB_REMOTE_ID, remote_id)
    if len(payload) > MAX_OPTION_LEN:
        raise Option82Error("option 82 payload exceeds 255 bytes")
    return payload


def decode(payload: bytes) -> dict:
    """Decode an Option 82 payload into a dict.

    Returns {"circuit_id": bytes|None, "remote_id": bytes|None,
             "port": str|None, "vlan": int|None, "binding": str|None,
             "suboptions": [(code, value), ...]}
    Raises Option82Error on malformed TLVs.
    """
    if len(payload) > MAX_OPTION_LEN:
        raise Option82Error("option 82 payload exceeds 255 bytes")
    subs = []
    i = 0
    while i < len(payload):
        if i + 2 > len(payload):
            raise Option82Error("truncated sub-option header")
        code = payload[i]
        length = payload[i + 1]
        i += 2
        if i + length > len(payload):
            raise Option82Error(f"truncated sub-option {code}")
        subs.append((code, payload[i:i + length]))
        i += length

    out = {
        "circuit_id": None,
        "remote_id": None,
        "port": None,
        "vlan": None,
        "binding": None,
        "suboptions": subs,
    }
    for code, value in subs:
        if code == SUB_CIRCUIT_ID and out["circuit_id"] is None:
            out["circuit_id"] = value
            try:
                text = value.decode("ascii")
            except UnicodeDecodeError:
                continue
            fields = {}
            for part in text.split(";"):
                if "=" in part:
                    key, _, val = part.partition("=")
                    fields[key] = val
            out["port"] = fields.get("port")
            try:
                out["vlan"] = int(fields["vlan"]) if "vlan" in fields else None
            except ValueError:
                out["vlan"] = None
            out["binding"] = fields.get("bind")
        elif code == SUB_REMOTE_ID and out["remote_id"] is None:
            out["remote_id"] = value
    return out


def matches_binding(payload: bytes, port: str, vlan: int, binding: str) -> bool:
    """True when the Option 82 payload identifies exactly this binding."""
    try:
        info = decode(payload)
    except Option82Error:
        return False
    return (
        info["port"] == port
        and info["vlan"] == vlan
        and info["binding"] == binding
    )
