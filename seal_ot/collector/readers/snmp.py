"""SNMP v2c reader: power and energy of one rack PDU (APC PowerNet-MIB, rPDU2)."""

from __future__ import annotations

import itertools
import os
import socket
import time

from ... import snmp_ber as ber

# rPDU2DeviceStatusPower: the MIB gives it in hundredths of kW. The outlet power object
# (rPDU2OutletMeteredStatusPower) is not used: the MIB does not state its unit.
DEVICE_POWER_HUNDREDTHS_KW = ber.parse_oid("1.3.6.1.4.1.318.1.1.26.4.3.1.5.1")
DEVICE_ENERGY_TENTHS_KWH = ber.parse_oid("1.3.6.1.4.1.318.1.1.26.4.3.1.9.1")

_request_ids = itertools.count(int.from_bytes(os.urandom(3), "big"))


def request(
    host: str,
    port: int,
    oids: list[ber.Oid],
    community: str = "public",
    timeout: float = 3.0,
    pdu_type: int = ber.GET,
    non_repeaters: int = 0,
    max_repetitions: int = 0,
) -> list[ber.VarBind]:
    """Send one PDU and return the varbinds of its response.

    Raises TimeoutError when the agent stays silent and IOError when it
    answers with an error status.
    """
    request_id = next(_request_ids) & 0x7FFFFFFF
    msg = ber.Message(
        community.encode(), pdu_type, request_id, [(oid, ber.NULL, None) for oid in oids], non_repeaters, max_repetitions
    )
    family = socket.getaddrinfo(host, port, type=socket.SOCK_DGRAM)[0][0]
    deadline = time.monotonic() + timeout
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.sendto(ber.encode_message(msg), (host, port))
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError(f"no SNMP response from {host}:{port}")
            sock.settimeout(left)
            try:
                data, _ = sock.recvfrom(65535)
            except ConnectionResetError:
                raise IOError(f"nothing listens on {host}:{port}/udp") from None
            try:
                reply = ber.decode_message(data)
            except ValueError:
                continue
            if reply.pdu_type == ber.RESPONSE and reply.request_id == request_id:
                break
    if reply.error_status:
        raise IOError(f"SNMP error-status {reply.error_status} at index {reply.error_index}")
    return reply.varbinds


def get(host: str, port: int, oids: list[ber.Oid], community: str = "public", timeout: float = 3.0) -> list[ber.VarBind]:
    return request(host, port, oids, community, timeout, ber.GET)


def get_next(host: str, port: int, oid: ber.Oid, community: str = "public", timeout: float = 3.0) -> ber.VarBind:
    return request(host, port, [oid], community, timeout, ber.GETNEXT)[0]


def read(host: str, port: int, community: str = "public", timeout: float = 3.0) -> tuple[float, float, float]:
    """(power_w, energy_in_wh, energy_out_wh) of one PDU.

    Power is rPDU2DeviceStatusPower, in hundredths of kW, so it moves in steps
    of 10 W. Energy is rPDU2DeviceStatusEnergy, in tenths of kWh, so it moves
    in steps of 100 Wh. Units are as stated in PowerNet-MIB. A PDU does not
    export, so energy_out is 0.0.
    """
    binds = get(host, port, [DEVICE_POWER_HUNDREDTHS_KW, DEVICE_ENERGY_TENTHS_KWH], community, timeout)
    values = []
    for oid, tag, value in binds:
        if tag != ber.INTEGER:
            raise IOError(f"PDU {host}:{port} has no integer at {ber.format_oid(oid)}")
        values.append(value)
    if len(values) != 2:
        raise IOError(f"PDU {host}:{port} answered {len(values)} values, expected 2")
    return values[0] * 10.0, values[1] * 100.0, 0.0
