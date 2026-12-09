"""BER encoding of the SNMP v2c subset used by the range (RFC 3416, RFC 3417).

Values travel as (tag, value) pairs: int for INTEGER and the unsigned
application types, bytes for OCTET STRING, a tuple of ints for an OID, None for
NULL and the v2c exceptions, and a list of pairs for constructed types.
"""

from __future__ import annotations

from dataclasses import dataclass, field

INTEGER, OCTET_STRING, NULL, OID, SEQUENCE = 0x02, 0x04, 0x05, 0x06, 0x30
IP_ADDRESS, COUNTER32, GAUGE32, TIMETICKS, OPAQUE, COUNTER64 = 0x40, 0x41, 0x42, 0x43, 0x44, 0x46
NO_SUCH_OBJECT, NO_SUCH_INSTANCE, END_OF_MIB_VIEW = 0x80, 0x81, 0x82
GET, GETNEXT, RESPONSE, SET, GETBULK = 0xA0, 0xA1, 0xA2, 0xA3, 0xA5

VERSION_2C = 1
NO_ERROR, TOO_BIG, GEN_ERR, NOT_WRITABLE = 0, 1, 5, 17

_UNSIGNED = (COUNTER32, GAUGE32, TIMETICKS, COUNTER64)
_EMPTY = (NULL, NO_SUCH_OBJECT, NO_SUCH_INSTANCE, END_OF_MIB_VIEW)

Oid = tuple[int, ...]
VarBind = tuple[Oid, int, object]


def parse_oid(text: str) -> Oid:
    return tuple(int(part) for part in text.strip(".").split("."))


def format_oid(oid: Oid) -> str:
    return ".".join(str(arc) for arc in oid)


def _length(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _base128(n: int) -> bytes:
    out = [n & 0x7F]
    n >>= 7
    while n:
        out.append(0x80 | (n & 0x7F))
        n >>= 7
    return bytes(reversed(out))


def _oid_content(oid: Oid) -> bytes:
    arcs = tuple(oid) + (0,) * (2 - len(oid))
    if arcs[0] > 2 or (arcs[0] < 2 and arcs[1] > 39) or min(arcs) < 0:
        raise ValueError(f"invalid OID {oid!r}")
    return b"".join(_base128(arc) for arc in (arcs[0] * 40 + arcs[1],) + arcs[2:])


def encode(tag: int, value=None) -> bytes:
    """One TLV for a (tag, value) pair."""
    if tag & 0x20:
        content = b"".join(encode(t, v) for t, v in value)
    elif tag == INTEGER or tag in _UNSIGNED:
        if tag in _UNSIGNED and value < 0:
            raise ValueError("unsigned type with a negative value")
        size = (value if value >= 0 else ~value).bit_length() // 8 + 1
        content = value.to_bytes(size, "big", signed=True)
    elif tag == OID:
        content = _oid_content(value)
    elif tag in _EMPTY:
        content = b""
    else:
        content = bytes(value)
    return bytes([tag]) + _length(len(content)) + content


def _oid_value(content: bytes) -> Oid:
    if content and content[-1] & 0x80:
        raise ValueError("truncated OID")
    subids, n = [], 0
    for byte in content:
        n = (n << 7) | (byte & 0x7F)
        if not byte & 0x80:
            subids.append(n)
            n = 0
    if not subids:
        return ()
    first = min(subids[0] // 40, 2)
    return (first, subids[0] - 40 * first, *subids[1:])


def decode(data: bytes, pos: int = 0) -> tuple[int, object, int]:
    """Decode the TLV at pos; returns (tag, value, position after it)."""
    if pos + 2 > len(data):
        raise ValueError("truncated TLV")
    tag = data[pos]
    if tag & 0x1F == 0x1F:
        raise ValueError("multi-byte tags are not used by SNMP")
    length = data[pos + 1]
    pos += 2
    if length & 0x80:
        count = length & 0x7F
        if count == 0 or count > 4 or pos + count > len(data):
            raise ValueError("bad length")
        length = int.from_bytes(data[pos : pos + count], "big")
        pos += count
    end = pos + length
    if end > len(data):
        raise ValueError("truncated content")
    content = data[pos:end]
    if tag & 0x20:
        items, at = [], 0
        while at < len(content):
            t, v, at = decode(content, at)
            items.append((t, v))
        return tag, items, end
    if tag == INTEGER or tag in _UNSIGNED:
        if not content:
            raise ValueError("empty integer")
        return tag, int.from_bytes(content, "big", signed=tag == INTEGER), end
    if tag == OID:
        return tag, _oid_value(content), end
    if tag in _EMPTY:
        return tag, None, end
    return tag, content, end


@dataclass
class Message:
    """An SNMP v1/v2c message holding one PDU.

    For GETBULK, error_status carries non-repeaters and error_index carries
    max-repetitions.
    """

    community: bytes
    pdu_type: int
    request_id: int
    varbinds: list[VarBind] = field(default_factory=list)
    error_status: int = 0
    error_index: int = 0
    version: int = VERSION_2C


def encode_message(msg: Message) -> bytes:
    varbinds = [(SEQUENCE, [(OID, oid), (tag, value)]) for oid, tag, value in msg.varbinds]
    pdu = [
        (INTEGER, msg.request_id),
        (INTEGER, msg.error_status),
        (INTEGER, msg.error_index),
        (SEQUENCE, varbinds),
    ]
    return encode(SEQUENCE, [(INTEGER, msg.version), (OCTET_STRING, msg.community), (msg.pdu_type, pdu)])


def _expect(pair: tuple[int, object], tag: int):
    if pair[0] != tag:
        raise ValueError(f"expected tag 0x{tag:02x}, got 0x{pair[0]:02x}")
    return pair[1]


def decode_message(data: bytes) -> Message:
    """Parse a datagram; raises ValueError for anything that is not a v1/v2c message."""
    tag, top, _ = decode(data)
    if tag != SEQUENCE or len(top) != 3:
        raise ValueError("not an SNMP message")
    version = _expect(top[0], INTEGER)
    community = _expect(top[1], OCTET_STRING)
    pdu_type, pdu = top[2]
    if pdu_type & 0xE0 != 0xA0 or len(pdu) != 4:
        raise ValueError("not an SNMP PDU")
    varbinds = []
    for item in _expect(pdu[3], SEQUENCE):
        pair = _expect(item, SEQUENCE)
        if len(pair) != 2:
            raise ValueError("bad varbind")
        varbinds.append((_expect(pair[0], OID), pair[1][0], pair[1][1]))
    return Message(
        community,
        pdu_type,
        _expect(pdu[0], INTEGER),
        varbinds,
        _expect(pdu[1], INTEGER),
        _expect(pdu[2], INTEGER),
        version,
    )
