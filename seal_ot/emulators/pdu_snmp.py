"""SNMP v2c emulator of a switched rack PDU (APC PowerNet-MIB, rPDU2 tables).

One UDP endpoint is one PDU. It answers GET, GETNEXT and GETBULK; a wrong
community gets no reply. Values come from the truth service at the moment of
each request.

Objects served (all instance 1, all INTEGER as in the MIB):

  rPDU2DeviceStatusPower        1.3.6.1.4.1.318.1.1.26.4.3.1.5.1     hundredths of kW
  rPDU2DeviceStatusEnergy       1.3.6.1.4.1.318.1.1.26.4.3.1.9.1     tenths of kWh
  rPDU2OutletMeteredStatusPower 1.3.6.1.4.1.318.1.1.26.9.4.3.1.7.1   W (assumed: the MIB states no unit)
  rPDU2OutletMeteredStatusEnergy 1.3.6.1.4.1.318.1.1.26.9.4.3.1.11.1 tenths of kWh

plus the index and name columns of both tables and sysDescr, sysObjectID,
sysUpTime and sysName. The PDU is modelled with a single metered outlet that
carries the whole load of the asset.
"""

from __future__ import annotations

import argparse
import bisect
import socketserver
from typing import Callable

from .. import snmp_ber as ber
from ..truth.model import Device, Site, load_site
from ..source_tamper import add_scenario_args, source_from_args
from ..truth.service import TruthClient

DEVICE_TYPE = "snmp_pdu"

SYSTEM = (1, 3, 6, 1, 2, 1, 1)
SYS_DESCR, SYS_OBJECT_ID, SYS_UPTIME, SYS_NAME = SYSTEM + (1, 0), SYSTEM + (2, 0), SYSTEM + (3, 0), SYSTEM + (5, 0)

APC = (1, 3, 6, 1, 4, 1, 318)
RPDU2 = APC + (1, 1, 26)
PRODUCT_OID = APC + (1, 3, 4, 6)  # masterSwitchrPDU2, the rPDU2 family identifier in PowerNet-MIB
DEVICE_STATUS = RPDU2 + (4, 3, 1)
OUTLET_METERED_STATUS = RPDU2 + (9, 4, 3, 1)

DEVICE_POWER = DEVICE_STATUS + (5, 1)
DEVICE_ENERGY = DEVICE_STATUS + (9, 1)
OUTLET_POWER = OUTLET_METERED_STATUS + (7, 1)
OUTLET_ENERGY = OUTLET_METERED_STATUS + (11, 1)

MAX_BULK_REPETITIONS = 25

StateSource = Callable[[str], dict]


def mib_view(device: Device, state: dict) -> dict[ber.Oid, tuple[int, object]]:
    """Every object the PDU exposes, keyed by OID, for one truth state."""
    watts = max(0.0, state["power_w"])
    tenths_kwh = int(state["energy_pos_wh"] / 100)
    return {
        SYS_DESCR: (ber.OCTET_STRING, b"SEAL-OT emulated switched rack PDU (PowerNet-MIB rPDU2)"),
        SYS_OBJECT_ID: (ber.OID, PRODUCT_OID),
        SYS_UPTIME: (ber.TIMETICKS, int(state["second"]) * 100 % 2**32),
        SYS_NAME: (ber.OCTET_STRING, device.id.encode()),
        DEVICE_STATUS + (1, 1): (ber.INTEGER, 1),
        DEVICE_STATUS + (3, 1): (ber.OCTET_STRING, device.id.encode()),
        DEVICE_POWER: (ber.INTEGER, round(watts / 10)),
        DEVICE_ENERGY: (ber.INTEGER, tenths_kwh),
        OUTLET_METERED_STATUS + (1, 1): (ber.INTEGER, 1),
        OUTLET_METERED_STATUS + (3, 1): (ber.OCTET_STRING, b"Outlet 1"),
        OUTLET_POWER: (ber.INTEGER, round(watts)),
        OUTLET_ENERGY: (ber.INTEGER, tenths_kwh),
    }


def _get(view: dict, oid: ber.Oid) -> ber.VarBind:
    if oid in view:
        return (oid, *view[oid])
    known_column = any(k[:-1] == oid[:-1] for k in view)
    return oid, ber.NO_SUCH_INSTANCE if known_column else ber.NO_SUCH_OBJECT, None


def _next(view: dict, ordered: list, oid: ber.Oid) -> ber.VarBind:
    i = bisect.bisect_right(ordered, oid)
    if i == len(ordered):
        return oid, ber.END_OF_MIB_VIEW, None
    return (ordered[i], *view[ordered[i]])


def answer(view: dict, request: ber.Message) -> ber.Message:
    """The Response PDU for one request against one view of the MIB."""
    reply = ber.Message(request.community, ber.RESPONSE, request.request_id)
    ordered = sorted(view)
    asked = [oid for oid, _, _ in request.varbinds]
    if request.pdu_type == ber.GET:
        reply.varbinds = [_get(view, oid) for oid in asked]
    elif request.pdu_type == ber.GETNEXT:
        reply.varbinds = [_next(view, ordered, oid) for oid in asked]
    elif request.pdu_type == ber.GETBULK:
        non_repeaters = min(max(request.error_status, 0), len(asked))
        repetitions = min(max(request.error_index, 0), MAX_BULK_REPETITIONS)
        reply.varbinds = [_next(view, ordered, oid) for oid in asked[:non_repeaters]]
        row = asked[non_repeaters:]
        for _ in range(repetitions if row else 0):
            binds = [_next(view, ordered, oid) for oid in row]
            reply.varbinds += binds
            row = [oid for oid, _, _ in binds]
            if all(tag == ber.END_OF_MIB_VIEW for _, tag, _ in binds):
                break
    else:
        reply.varbinds = request.varbinds
        reply.error_status, reply.error_index = ber.NOT_WRITABLE, 1 if asked else 0
    return reply


def pick_device(site: Site, device_id: str | None = None) -> Device:
    for d in site.devices:
        if d.type == DEVICE_TYPE and device_id in (None, d.id):
            return d
    wanted = DEVICE_TYPE if device_id is None else f"{DEVICE_TYPE} {device_id!r}"
    raise ValueError(f"site {site.name} has no device {wanted}")


def make_server(
    site: Site,
    source: StateSource,
    host: str = "127.0.0.1",
    port: int = 0,
    community: str = "public",
    device_id: str | None = None,
):
    device = pick_device(site, device_id)
    secret = community.encode()

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            data, sock = self.request
            try:
                request = ber.decode_message(data)
            except (ValueError, TypeError, IndexError):
                return
            if request.version != ber.VERSION_2C or request.community != secret:
                return
            if request.pdu_type not in (ber.GET, ber.GETNEXT, ber.GETBULK, ber.SET):
                return
            try:
                reply = answer(mib_view(device, source(device.asset)), request)
            except Exception:
                reply = ber.Message(secret, ber.RESPONSE, request.request_id, request.varbinds, ber.GEN_ERR)
            sock.sendto(ber.encode_message(reply), self.client_address)

    class Server(socketserver.ThreadingUDPServer):
        daemon_threads = True

    return Server((host, port), Handler)


def main(argv=None):
    ap = argparse.ArgumentParser(description="SEAL-OT SNMP rack PDU emulator")
    ap.add_argument("--site", required=True)
    ap.add_argument("--truth", required=True, help="base URL of the truth service")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=161)
    ap.add_argument("--community", default="public")
    ap.add_argument("--device", default=None, help="device id (default: first snmp_pdu device)")
    add_scenario_args(ap)
    args = ap.parse_args(argv)
    server = make_server(
        load_site(args.site), source_from_args(args, TruthClient(args.truth).asset_state), args.host, args.port, args.community, args.device
    )
    print(f"snmp pdu emulator listening on {args.host}:{args.port}/udp", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
