"""Redfish emulator for the baseboard management controllers of the site.

One HTTP endpoint serves one chassis per device, as a rack manager does. Values
come from the truth service at the moment of each request.
"""

from __future__ import annotations

import argparse
import json
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable
from urllib.parse import unquote, urlsplit

from ..truth.model import Device, Site, load_site
from ..source_tamper import add_scenario_args, source_from_args
from ..truth.service import TruthClient

DEVICE_TYPE = "redfish_bmc"
ROOT = "/redfish/v1"

StateSource = Callable[[str], dict]


def service_root(site: Site) -> dict:
    return {
        "@odata.id": ROOT,
        "@odata.type": "#ServiceRoot.v1_15_0.ServiceRoot",
        "Id": "RootService",
        "Name": "Root Service",
        "RedfishVersion": "1.17.0",
        "UUID": str(uuid.uuid5(uuid.NAMESPACE_DNS, f"{site.name}.seal-ot")),
        "Product": "SEAL-OT emu-bmc-redfish",
        "Vendor": "SEAL-OT",
        "Chassis": {"@odata.id": f"{ROOT}/Chassis"},
        "Links": {},
    }


def chassis_collection(devices: list[Device]) -> dict:
    return {
        "@odata.id": f"{ROOT}/Chassis",
        "@odata.type": "#ChassisCollection.ChassisCollection",
        "Name": "Chassis Collection",
        "Members@odata.count": len(devices),
        "Members": [{"@odata.id": f"{ROOT}/Chassis/{d.id}"} for d in devices],
    }


def chassis(device: Device) -> dict:
    base = f"{ROOT}/Chassis/{device.id}"
    return {
        "@odata.id": base,
        "@odata.type": "#Chassis.v1_22_0.Chassis",
        "Id": device.id,
        "Name": f"Chassis {device.id}",
        "ChassisType": "RackMount",
        "Manufacturer": "SEAL-OT",
        "Model": "emu-bmc-redfish",
        "SerialNumber": device.id,
        "PowerState": "On",
        "Status": {"State": "Enabled", "Health": "OK"},
        "Power": {"@odata.id": f"{base}/Power"},
        "EnvironmentMetrics": {"@odata.id": f"{base}/EnvironmentMetrics"},
    }


def power(device: Device, state: dict) -> dict:
    base = f"{ROOT}/Chassis/{device.id}/Power"
    return {
        "@odata.id": base,
        "@odata.type": "#Power.v1_7_1.Power",
        "Id": "Power",
        "Name": "Power",
        "PowerControl": [
            {
                "@odata.id": f"{base}#/PowerControl/0",
                "MemberId": "0",
                "Name": "Chassis Power Control",
                "PowerConsumedWatts": round(state["power_w"], 1),
                "Status": {"State": "Enabled", "Health": "OK"},
            }
        ],
    }


def environment_metrics(device: Device, state: dict) -> dict:
    return {
        "@odata.id": f"{ROOT}/Chassis/{device.id}/EnvironmentMetrics",
        "@odata.type": "#EnvironmentMetrics.v1_3_0.EnvironmentMetrics",
        "Id": "EnvironmentMetrics",
        "Name": "Chassis Environment Metrics",
        "PowerWatts": {"Reading": round(state["power_w"], 1)},
        "EnergykWh": {"Reading": round(state["energy_pos_wh"] / 1000, 6)},
    }


def error_body(message_id: str, message: str) -> dict:
    return {
        "error": {
            "code": f"Base.1.15.{message_id}",
            "message": message,
            "@Message.ExtendedInfo": [
                {
                    "@odata.type": "#Message.v1_1_2.Message",
                    "MessageId": f"Base.1.15.{message_id}",
                    "Message": message,
                    "Severity": "Critical",
                    "Resolution": "Check the URI and resubmit the request.",
                }
            ],
        }
    }


def make_server(site: Site, source: StateSource, host: str = "127.0.0.1", port: int = 0) -> ThreadingHTTPServer:
    devices = [d for d in site.devices if d.type == DEVICE_TYPE]
    by_id = {d.id: d for d in devices}

    def resolve(path: str) -> dict | None:
        """Body of the resource at a normalised path, or None when it does not exist."""
        if path == "/redfish":
            return {"v1": f"{ROOT}/"}
        if path == ROOT:
            return service_root(site)
        if path == f"{ROOT}/Chassis":
            return chassis_collection(devices)
        if not path.startswith(f"{ROOT}/Chassis/"):
            return None
        parts = path[len(f"{ROOT}/Chassis/"):].split("/")
        device = by_id.get(parts[0])
        if device is None:
            return None
        if len(parts) == 1:
            return chassis(device)
        if parts[1:] == ["Power"]:
            return power(device, source(device.asset))
        if parts[1:] == ["EnvironmentMetrics"]:
            return environment_metrics(device, source(device.asset))
        return None

    class Handler(BaseHTTPRequestHandler):
        server_version = "seal-ot-redfish"

        def log_message(self, *args):
            pass

        def _send(self, code: int, body: dict):
            data = json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("OData-Version", "4.0")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            raw = urlsplit(self.path).path
            path = unquote(raw).rstrip("/")
            try:
                body = resolve(path)
            except Exception as exc:
                self._send(503, error_body("ServiceTemporarilyUnavailable", f"The truth source failed: {exc}"))
                return
            if body is None:
                self._send(404, error_body("ResourceMissingAtURI", f"The resource at the URI '{raw}' was not found."))
            else:
                self._send(200, body)

    class Server(ThreadingHTTPServer):
        daemon_threads = True

    return Server((host, port), Handler)


def main(argv=None):
    ap = argparse.ArgumentParser(description="SEAL-OT Redfish BMC emulator")
    ap.add_argument("--site", required=True)
    ap.add_argument("--truth", required=True, help="base URL of the truth service")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8000)
    add_scenario_args(ap)
    args = ap.parse_args(argv)
    server = make_server(load_site(args.site), source_from_args(args, TruthClient(args.truth).asset_state), args.host, args.port)
    print(f"redfish emulator listening on {args.host}:{args.port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
