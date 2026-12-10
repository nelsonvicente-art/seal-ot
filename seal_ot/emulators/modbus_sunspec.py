"""Modbus TCP emulator for a SunSpec energy meter (model 203) and inverter (model 103).

One TCP endpoint serves several unit ids, as a site gateway does. Values come
from the truth service at the moment of each request.
"""

from __future__ import annotations

import argparse
import socketserver
import struct
from typing import Callable

from .. import sunspec
from ..truth.model import Site, load_site
from ..source_tamper import add_scenario_args, source_from_args
from ..truth.service import TruthClient

ILLEGAL_FUNCTION, ILLEGAL_ADDRESS, ILLEGAL_VALUE, GATEWAY_NO_TARGET = 1, 2, 3, 0x0B

StateSource = Callable[[str], dict]


def meter_registers(device_id: str, state: dict) -> list[int]:
    w = state["power_w"]
    amps = abs(w) / (3 * 230.0)
    return sunspec.device_map(
        {"Mn": "SEAL-OT", "Md": "emu-meter-203", "SN": device_id, "DA": 1},
        203,
        {
            "A": round(amps * 10), "A_SF": -1,
            "PhV": 2300, "V_SF": -1,
            "Hz": 5000, "Hz_SF": -2,
            "W": round(w / 10), "W_SF": 1,
            "TotWhImp": int(state["energy_pos_wh"]),
            "TotWhExp": int(state["energy_neg_wh"]),
            "TotWh_SF": 0,
        },
    )


def inverter_registers(device_id: str, state: dict) -> list[int]:
    w = state["power_w"]
    return sunspec.device_map(
        {"Mn": "SEAL-OT", "Md": "emu-inverter-103", "SN": device_id, "DA": 1},
        103,
        {
            "A": round(w / (3 * 230.0) * 10), "A_SF": -1,
            "PhVphA": 2300, "PhVphB": 2300, "PhVphC": 2300, "V_SF": -1,
            "W": round(w / 10), "W_SF": 1,
            "Hz": 5000, "Hz_SF": -2,
            "WH": int(state["energy_pos_wh"]), "WH_SF": 0,
            "St": 4 if w > 0 else 2,
        },
    )


_BUILDERS = {"sunspec_meter": meter_registers, "sunspec_inverter": inverter_registers}


def make_server(site: Site, source: StateSource, host: str = "127.0.0.1", port: int = 0):
    units = {d.unit: d for d in site.devices if d.type in _BUILDERS}

    class Handler(socketserver.BaseRequestHandler):
        def _recv(self, n: int) -> bytes | None:
            buf = b""
            while len(buf) < n:
                chunk = self.request.recv(n - len(buf))
                if not chunk:
                    return None
                buf += chunk
            return buf

        def handle(self):
            while True:
                header = self._recv(7)
                if header is None:
                    return
                tid, pid, length, unit = struct.unpack(">HHHB", header)
                if pid != 0 or not 2 <= length <= 253:
                    return
                pdu = self._recv(length - 1)
                if pdu is None:
                    return
                reply = self._answer(unit, pdu)
                self.request.sendall(struct.pack(">HHHB", tid, 0, len(reply) + 1, unit) + reply)

        def _answer(self, unit: int, pdu: bytes) -> bytes:
            fc = pdu[0]
            if fc not in (3, 4):
                return bytes([fc | 0x80, ILLEGAL_FUNCTION])
            if len(pdu) != 5:
                return bytes([fc | 0x80, ILLEGAL_VALUE])
            address, count = struct.unpack(">HH", pdu[1:5])
            if not 1 <= count <= 125:
                return bytes([fc | 0x80, ILLEGAL_VALUE])
            device = units.get(unit)
            if device is None:
                return bytes([fc | 0x80, GATEWAY_NO_TARGET])
            regs = _BUILDERS[device.type](device.id, source(device.asset))
            start = address - sunspec.BASE_ADDRESS
            if start < 0 or start + count > len(regs):
                return bytes([fc | 0x80, ILLEGAL_ADDRESS])
            data = struct.pack(f">{count}H", *regs[start : start + count])
            return bytes([fc, len(data)]) + data

    class Server(socketserver.ThreadingTCPServer):
        allow_reuse_address = True
        daemon_threads = True

    return Server((host, port), Handler)


def main(argv=None):
    ap = argparse.ArgumentParser(description="SEAL-OT Modbus/SunSpec emulator")
    ap.add_argument("--site", required=True)
    ap.add_argument("--truth", required=True, help="base URL of the truth service")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=502)
    add_scenario_args(ap)
    args = ap.parse_args(argv)
    server = make_server(load_site(args.site), source_from_args(args, TruthClient(args.truth).asset_state), args.host, args.port)
    print(f"modbus emulator listening on {args.host}:{args.port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
